package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dromas-dev/dromas-client/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The suite runs against the in-memory store, or, with DROMAS_TEST_POSTGRES
// set, against PostgreSQL: every test, plus the ones that need a shared store
// with a feed, in a schema of the run's own, in a database of the run's own,
// bodies in a directory of the run's own. The server is the one libpq's
// environment names (PGHOST, PGPORT, PGUSER, PGPASSWORD, PGDATABASE,
// PGSSLMODE), as dromas-server serve finds its own; TestMain makes the run's
// database from PGDATABASE's and names it in PGDATABASE in its place. Name a
// server kept for tests, never one a running dromas-server uses: it needs
// wal_level = logical, a role with REPLICATION and CREATEDB, and a
// replication slot and WAL sender for each store the tests run at once.
// Each schema is migrated by that role (Migrate), as dromas-server migrate
// does as the schema's owner, and every store runs as a role of the run's
// own that owns nothing, as serve does: REPLICATION, and the grants
// README.md names (pgURL), so a privilege the store needs and the
// grants lack fails every test; an account and an adopt key are made as
// the owner, as dromas-server account makes them (operator). The environment's role needs CREATEROLE.
// TestMain drops the run's databases and the role, and removes its bodies
// directory, once every test has run.

func onPostgres() bool { return os.Getenv("DROMAS_TEST_POSTGRES") != "" }

var (
	testSchemaOnce sync.Once
	testSchema     string
	testBodies     string
)

// testDatabase is this run's schema and bodies directory, made on first use;
// t may be nil.
func testDatabase(t testing.TB) (string, string) {
	if t != nil {
		t.Helper()
	}
	testSchemaOnce.Do(func() {
		testSchema = "t_" + randomHex(6)
		dir, err := os.MkdirTemp("", "dromas-bodies-")
		if err != nil {
			panic(err)
		}
		testBodies = dir
	})
	return testSchema, testBodies
}

func newTestStore(t *testing.T, now func() time.Time) (Store, func() bool) {
	t.Helper()
	if !onPostgres() {
		return NewMemStore(now), nil
	}
	s := startPostgres(t, now)
	return s, s.Ready
}

func TestMain(m *testing.M) {
	base := os.Getenv("PGDATABASE")
	if onPostgres() {
		// The run's schema is made and migrated in the run's database before
		// any test starts a store, so the feeds there decode no DDL: every
		// other schema is in a database of its own (ownDatabase).
		db, err := newDatabase("")
		if err != nil {
			fmt.Fprintf(os.Stderr, "making the run's database: %v\n", err)
			os.Exit(1)
		}
		runDatabase = db
		_ = os.Setenv("PGDATABASE", db)
		schema, _ := testDatabase(nil)
		if err := migrate(schema); err != nil {
			fmt.Fprintf(os.Stderr, "migrating the run's schema %s: %v\n", schema, err)
			os.Exit(1)
		}
	}
	code := m.Run()
	if onPostgres() {
		_ = os.Setenv("PGDATABASE", base)
		schemasMu.Lock()
		all := append(databases, runDatabase)
		schemasMu.Unlock()
		for _, db := range all {
			if err := dropDatabase(db); err != nil {
				fmt.Fprintf(os.Stderr, "dropping the database %s: %v\n", db, err)
				code = max(code, 1)
			}
		}
		if err := dropRuntimeRole(); err != nil {
			fmt.Fprintf(os.Stderr, "dropping the role %s: %v\n", appRole.name, err)
			code = max(code, 1)
		}
		_ = os.RemoveAll(testBodies)
	}
	os.Exit(code)
}

// A schema a test makes for itself is in a database of its own, dropped when
// the run ends, so no other test's feed decodes its DDL: logical decoding
// reads only its slot's database (decode.c drops another database's records
// before it maps a change to its relation), and a feed decoding a change it
// cannot map to a relation loses its place ("could not map filenumber",
// dromas-dev/dromas-server#271). The run's own schema is migrated before any
// test starts (TestMain), so the run's database carries no DDL while its
// feeds decode.
var (
	schemasMu   sync.Mutex
	ownDatabase = map[string]string{} // a test's schema → its database
	databases   []string              // every database the run made but its own
	runDatabase string
)

// newSchema is a schema of the test's own, in a database of its own,
// dropped when the run ends.
func newSchema(t testing.TB) string {
	t.Helper()
	schema := "t_" + randomHex(6)
	inItsOwnDatabase(t, schema)
	return schema
}

// inItsOwnDatabase makes a database for schema, which every connection
// to schema then names (connString).
func inItsOwnDatabase(t testing.TB, schema string) {
	t.Helper()
	db, err := newDatabase(schema)
	if err != nil {
		t.Fatalf("a database for the schema %s: %v", schema, err)
	}
	schemasMu.Lock()
	ownDatabase[schema] = db
	databases = append(databases, db)
	schemasMu.Unlock()
}

// newDatabase makes a database of the run's own, for schema.
func newDatabase(schema string) (string, error) {
	db := "t_" + randomHex(6)
	err := asTestRole("", func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "CREATE DATABASE "+db)
		return err
	})
	if err != nil {
		return "", fmt.Errorf("CREATE DATABASE %s for %q: %w", db, schema, err)
	}
	return db, nil
}

// connString is the connection string of schema's database: libpq's
// environment's, the run's, or a test's own.
func connString(schema string) string {
	schemasMu.Lock()
	defer schemasMu.Unlock()
	if db, ok := ownDatabase[schema]; ok {
		return "dbname=" + db
	}
	return ""
}

// dropDatabase drops a database the run made, once the stores on it are
// gone: a temporary slot goes with its walsender's session, which may end
// a moment after the store that held it closed (55006, object in use).
func dropDatabase(db string) error {
	for start := time.Now(); ; time.Sleep(100 * time.Millisecond) {
		err := asTestRole("", func(ctx context.Context, conn *pgx.Conn) error {
			_, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db+" WITH (FORCE)")
			return err
		})
		if !isPgCode(err, "55006") || time.Since(start) > 30*time.Second {
			return err
		}
	}
}

// The run's runtime role, made on first use.
var appRole struct {
	once           sync.Once
	name, password string
	err            error
}

// migrated is each schema's migration, once: a schema's grants, then
// Migrate.
var migrated sync.Map // schema → func() error

// pgURL is the connection string of a store on schema, as the run's runtime
// role, schema made and migrated first, its tables granted to the role by
// the default privileges README.md names.
func pgURL(t testing.TB, schema string) string {
	t.Helper()
	if err := migrate(schema); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace("user=" + appRole.name + " password=" + appRole.password + " " + connString(schema))
}

// migrate makes the run's runtime role, once, then makes schema and
// migrates it, once.
func migrate(schema string) error {
	appRole.once.Do(func() {
		appRole.name, appRole.password = "t_"+randomHex(6)+"_app", randomHex(16)
		appRole.err = asTestRole("", func(ctx context.Context, conn *pgx.Conn) error {
			_, err := conn.Exec(ctx, "CREATE ROLE "+appRole.name+" LOGIN REPLICATION PASSWORD '"+appRole.password+"'")
			return err
		})
	})
	if appRole.err != nil {
		return fmt.Errorf("the runtime role: %w", appRole.err)
	}
	once, _ := migrated.LoadOrStore(schema, sync.OnceValue(func() error {
		err := asTestRole(schema, func(ctx context.Context, conn *pgx.Conn) error {
			for _, q := range []string{
				"CREATE SCHEMA IF NOT EXISTS " + quotedSchema(schema),
				"GRANT USAGE ON SCHEMA " + quotedSchema(schema) + " TO " + appRole.name,
				"ALTER DEFAULT PRIVILEGES IN SCHEMA " + quotedSchema(schema) + " GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO " + appRole.name,
			} {
				if _, err := conn.Exec(ctx, q); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, _, err = Migrate(ctx, connString(schema), schema, nil)
		return err
	}))
	if err := once.(func() error)(); err != nil {
		return fmt.Errorf("migrating %s: %w", schema, err)
	}
	return nil
}

// asTestRole runs f on a connection to schema's database as the role
// libpq's environment names.
func asTestRole(schema string, f func(context.Context, *pgx.Conn) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := pgx.Connect(ctx, connString(schema))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.Background()) }()
	return f(ctx, conn)
}

// dropRuntimeRole drops the run's runtime role, if it made one, once its
// schemas are gone.
func dropRuntimeRole() error {
	if appRole.name == "" || appRole.err != nil {
		return nil
	}
	return asTestRole("", func(ctx context.Context, conn *pgx.Conn) error {
		if _, err := conn.Exec(ctx, "DROP OWNED BY "+appRole.name); err != nil {
			return err
		}
		_, err := conn.Exec(ctx, "DROP ROLE "+appRole.name)
		return err
	})
}

// startPostgres is a store on the run's schema, started, stopped when the
// test ends.
func startPostgres(t testing.TB, now func() time.Time) *Memory {
	t.Helper()
	schema, bodies := testDatabase(t)
	return startPostgresIn(t, schema, bodies, now, nil)
}

// freshDatabase is a schema and a bodies directory of the test's own,
// dropped when it ends, for a test that must know every row there.
func freshDatabase(t *testing.T) (string, string) {
	t.Helper()
	return newSchema(t), t.TempDir()
}

// startPostgresIn is a store on schema, its bodies under the directory
// bodies, its config changed by with if set, started and ready, stopped when
// the test ends. A feed that loses its place fails the test, unless with
// sets Fatal.
func startPostgresIn(t testing.TB, schema, bodies string, now func() time.Time, with func(*PostgresConfig)) *Memory {
	t.Helper()
	s, ctx := newPostgresIn(t, schema, bodies, now, with)
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	untilReady(t, s)
	return s
}

// untilReady waits for a store just started to be ready: its feed's first
// sync, which waits on a keepalive from the walsender, sent only every
// wal_sender_timeout/2 while it decodes WAL the publication leaves out
// (another test's schema). A session silent for feedSilentAfter is lost.
func untilReady(t testing.TB, s *Memory) {
	t.Helper()
	for start := time.Now(); !s.Ready(); time.Sleep(10 * time.Millisecond) {
		if time.Since(start) > feedSilentAfter {
			t.Fatalf("the store is not ready %v after its start", feedSilentAfter)
		}
	}
}

// newPostgresIn is startPostgresIn's store not yet started, and the context
// to start it with.
func newPostgresIn(t testing.TB, schema, bodies string, now func() time.Time, with func(*PostgresConfig)) (*Memory, context.Context) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	c := PostgresConfig{
		URL:          pgURL(t, schema),
		Schema:       schema,
		DataDir:      bodies,
		Now:          now,
		MailboxCache: 100,
		MaxConns:     4,
		SyncInterval: 50 * time.Millisecond, // so fed waits a moment
		Fatal:        func(err error) { t.Errorf("feed: %v", err) },
	}
	if with != nil {
		with(&c)
	}
	s, err := NewPostgresStore(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	return s, ctx
}

// sharedEnv is an env on a shared store with a feed, PostgreSQL; the test is
// skipped without.
func sharedEnv(t *testing.T) (*env, *Memory) {
	t.Helper()
	if !onPostgres() {
		t.Skip("needs PostgreSQL: DROMAS_TEST_POSTGRES")
	}
	e := newEnv(t, relaxed())
	return e, e.store.(*Memory)
}

// pg is s's PostgreSQL backend, under the fault injector where a test put one
// over it (injectFaults).
func (s *Memory) pg() *pgBackend {
	b, _ := pgOf(s)
	return b
}

// pgOf is s's PostgreSQL backend, under the fault injector where a test put
// one over it, if it is on one.
func pgOf(s *Memory) (*pgBackend, bool) {
	b := s.backend
	if f, ok := b.(*faults); ok {
		b = f.Backend
	}
	pg, ok := b.(*pgBackend)
	return pg, ok
}

// fed waits until st's feed has applied every change committed before now:
// the echoes of what the test has written, which, landing during a read,
// keep that read's fill out of memory and cost the next use a read of its
// own. A test that counts reads starts from there. In memory, no wait.
func fed(t testing.TB, st Store) {
	t.Helper()
	s, ok := onPg(st)
	if !ok {
		return
	}
	now := monoNanos(time.Now())
	for range 1000 {
		if s.pg().synced.Load() >= now {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("after ten seconds the feed has not applied what was written before")
}

// steady is st with the feed's echoes of what the test wrote applied
// (fed), and each of mailboxes held in memory again: a mailbox's own
// registration and the feed's echo of it land in either order, and one
// that lands first drops what memory held of the address, so its next use
// reads it once. A test of what a mailbox's use reads in the steady state
// starts from there.
func steady(t testing.TB, st Store, mailboxes ...protocol.Address) {
	t.Helper()
	if _, ok := onPg(st); !ok {
		return
	}
	fed(t, st)
	for _, a := range mailboxes {
		switch _, err := st.Mailbox(context.Background(), a); {
		case errors.Is(err, ErrNotFound):
			continue // not this store's: a test's server may be on another
		case err != nil:
			t.Fatal(err)
		}
		if _, err := st.Count(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
}

// onPg is the store as memory over the PostgreSQL backend, if it is, the
// fault injector between them or not: a test that injects faults waits on
// its feed as any other does.
func onPg(st Store) (*Memory, bool) {
	s, ok := st.(*Memory)
	if !ok {
		return nil, false
	}
	_, ok = pgOf(s)
	return s, ok
}

// operator is a store on st's database as dromas-server account opens one,
// for the operator's commands, which alone make an account or an adopt key
// (migration 00007): on PostgreSQL, as the role libpq's environment names,
// which migrated st's schema and so owns it, not started, so it follows no
// feed, beside any faults st's backend is injected with; in memory, st
// itself.
func operator(t testing.TB, st Store) Store {
	t.Helper()
	m, ok := st.(*Memory)
	if !ok {
		return st
	}
	b := m.backend
	if f, ok := b.(*faults); ok {
		b = f.Backend
	}
	p, ok := b.(*pgBackend)
	if !ok {
		return st
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s, err := NewPostgresStore(ctx, PostgresConfig{URL: connString(p.schema), Schema: p.schema, Now: m.now, MaxConns: 1})
	if err != nil {
		t.Fatalf("the operator's store: %v", err)
	}
	return s
}

// pool is a connection pool on the run's schema, for a test's reads of the
// tables as they are.
func (s *Memory) pool() *pgxpool.Pool { return s.pg().pool }

// failOnce makes the PostgreSQL backend fail once between the two steps of
// a write, as a crash there would.
func failOnce(s *Memory, point string) {
	var mu sync.Mutex
	done := false
	s.pg().crash = func(p string) error {
		mu.Lock()
		defer mu.Unlock()
		if p == point && !done {
			done = true
			return errors.New("injected: a crash " + p)
		}
		return nil
	}
}

// storedMsg reads a message's row as it is, or nil.
func (s *Memory) storedMsg(t *testing.T, mailbox protocol.Address, id [32]byte) row {
	t.Helper()
	rows, err := rowsOf(s.pool().Query(context.Background(), `SELECT * FROM messages WHERE box = $1 AND id = $2`, mailbox[:], id[:]))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		return nil
	}
	return rows[0]
}

// storedRecord reads a mailbox's record as it is, or nil.
func (s *Memory) storedRecord(t *testing.T, a protocol.Address) row {
	t.Helper()
	rows, err := rowsOf(s.pool().Query(context.Background(), `SELECT * FROM mailboxes WHERE addr = $1`, a[:]))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		return nil
	}
	return rows[0]
}

// bodyKeyOf is where a live message's body is kept, as its row names it.
func (s *Memory) bodyKeyOf(t *testing.T, mailbox protocol.Address, id [32]byte) string {
	t.Helper()
	r := s.storedMsg(t, mailbox, id)
	if r == nil {
		t.Fatalf("no row of the message %s", hexID(id))
	}
	_, key, err := msgOf(mailbox, r)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// bodiesOf is the keys of the bodies kept of mailbox's messages, in a
// directory of bodies.
func (s *Memory) bodiesOf(t *testing.T, mailbox protocol.Address) []string {
	t.Helper()
	var keys []string
	err := fs.WalkDir(s.pg().bodiesDir.root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if _, key, ok := strings.Cut(p, "/"); err == nil && ok && !d.IsDir() && strings.HasPrefix(key, mailbox.String()+"/") {
			keys = append(keys, key) // under its hour
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

// hasBody reports whether a body is kept under key.
func (s *Memory) hasBody(t *testing.T, key string) bool {
	t.Helper()
	_, err := s.pg().bodies.Get(context.Background(), key, 0, 0)
	if err != nil && !errors.Is(err, errNoBody) {
		t.Fatal(err)
	}
	return err == nil
}

// bodyExists reports whether a live message's body is kept: the message's
// row names it.
func (s *Memory) bodyExists(t *testing.T, mailbox protocol.Address, id [32]byte) bool {
	t.Helper()
	if s.storedMsg(t, mailbox, id) == nil {
		return false
	}
	return s.hasBody(t, s.bodyKeyOf(t, mailbox, id))
}

// lists reports whether the mailboxes table holds mailbox a under account.
func (s *Memory) lists(t *testing.T, account string, a protocol.Address, want bool) {
	t.Helper()
	var n int
	if err := s.pool().QueryRow(context.Background(), `SELECT count(*) FROM mailboxes WHERE account = $1 AND addr = $2`, account, a[:]).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if (n > 0) != want {
		t.Fatalf("the mailboxes table lists %s under %q: %v, want %v", a, account, n > 0, want)
	}
}

// A schema is a lowercase identifier and no system schema's name.
func TestASchemaNameIsNoSystemSchemas(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"pg_catalog", "pg_toast", "pg_dromas", "information_schema", "Dromas", "1dromas"} {
		if got, err := schemaName(bad); err == nil {
			t.Errorf("schema %q taken as %q", bad, got)
		}
	}
	for _, good := range []string{"public", "dromas", "user", "order", "pgdromas"} {
		if got, err := schemaName(good); err != nil || got != good {
			t.Errorf("schema %q: %q, %v", good, got, err)
		}
	}
	if got := quotedSchema("user"); got != `"user"` {
		t.Errorf("schema user is written %s", got)
	}
}

// A schema named by a reserved word is made, migrated and served: its name
// is written quoted wherever it is written.
func TestASchemaNamedByAReservedWordIsServed(t *testing.T) {
	t.Parallel()
	if !onPostgres() {
		t.Skip("needs PostgreSQL: DROMAS_TEST_POSTGRES")
	}
	const schema = "order"
	ctx := context.Background()
	// The name is a word, not a run's own, so its database is.
	inItsOwnDatabase(t, schema)
	s := startPostgresIn(t, schema, t.TempDir(), nil, nil)
	var n int
	if err := s.pool().QueryRow(ctx, "SELECT count(*)::int FROM mailboxes").Scan(&n); err != nil || n != 0 {
		t.Fatalf("the mailboxes of schema %q: %d, %v", schema, n, err)
	}
}
