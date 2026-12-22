package packages

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"tiger2go/internal/db"
)

const example = `{"name":"express","versions":{"1.2.3":{"name":"express","version":"1.2.3","deprecated":"obsolete"},"1.2.4":{"name":"express","version":"1.2.4"}},"time":{"1.2.4":"2024-02-02T00:00:00Z"},"dist-tags":{"latest":"1.2.4"}}`

func TestMetadata(t *testing.T) {
	npm := target{"npm", "express", true}
	rows, err := npm.parse([]byte(example))
	require.NoError(t, err)
	require.True(t, rows[0].Deprecated)
	require.True(t, rows[1].Latest)
	require.Equal(t, "pkg:npm/express@1.2.4", rows[1].PURL)
	for _, s := range []string{"", "/../x", "a?b", "a%b", "a#b", "host/x", "@npm/.."} {
		require.Empty(t, target{"npm", s, false}.endpoint())
	}
	for _, bad := range []string{"{}", example[:20], strings.Replace(example, "express", "another", 1), strings.Replace(example, "2024-02", "2099-02", 1)} {
		_, err = npm.parse([]byte(bad))
		require.Error(t, err)
	}
	py := target{"pypi", "my-name", false}
	rows, err = py.parse([]byte(`{"name":"My_Name","versions":["2.0","2.1rc1"],"files":[{"filename":"my_name-2.0-py3-none-any.whl","upload-time":"2020-01-01T00:00:00Z","yanked":"fix"},{"filename":"my-name-2.0.tar.gz","yanked":false},{"filename":"my-name-2.1rc1.tar.gz","yanked":true}]}`))
	require.NoError(t, err)
	require.False(t, rows[0].Withdrawn)
	require.True(t, rows[1].Withdrawn && rows[1].Pre)
	require.NotNil(t, rows[0].Date)
	net := target{"dotnet", "8.0", true}
	rows, err = net.parse([]byte(`{"channel-version":"8.0","releases":[{"release-date":"2024-01-03","runtime":{"version":"8.0.1"},"sdk":{"version":"8.0.101"},"sdks":[{"version":"8.0.101"},{"version":"8.0.202"}]}]}`))
	require.NoError(t, err)
	require.Len(t, rows, 3)
	require.Equal(t, "dotnet-sdk", rows[1].Name)
	node := target{"nodejs", "nodejs", true}
	rows, err = node.parse([]byte(`[{"version":"v21.0.0","date":"2024-01-01","files":["linux"]}]`))
	require.NoError(t, err)
	require.Equal(t, "21.0.0", rows[0].Version)
	_, err = node.parse([]byte(`[{"version":"v21","date":"oops"}]`))
	require.Error(t, err)
	t.Setenv("TIGERFETCH_PACKAGES_PER_REGISTRY", "30")
	require.Equal(t, 30, budget())
	t.Setenv("TIGERFETCH_PACKAGES_PER_REGISTRY", "20000")
	require.Equal(t, 256, budget())
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestLimits(t *testing.T) {
	require.Equal(t, 48<<20, responseLimit(target{"npm", "vite", true}.endpoint()))
	require.Equal(t, 48<<20, responseLimit(target{"pypi", "ddtrace", true}.endpoint()))
	require.Equal(t, 16<<20, responseLimit(nodeURL))
	require.Equal(t, 16<<20, responseLimit(target{"dotnet", "8.0", true}.endpoint()))
	c := &http.Client{Transport: transport(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, ContentLength: (48 << 20) + 1, Body: http.NoBody}, nil
	})}
	_, _, err := get(context.Background(), c, target{"npm", "next", true}.endpoint(), "")
	require.ErrorIs(t, err, errInvalid)
}

func TestConditional(t *testing.T) {
	ctx := context.Background()
	for _, status := range []int{304, 429, 302, 200} {
		c := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
			require.Equal(t, "rev", r.Header.Get("If-None-Match"))
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(example))}, nil
		})}
		b, _, err := get(ctx, c, nodeURL, "rev")
		switch status {
		case 304:
			require.NoError(t, err)
			require.Nil(t, b)
		case 429:
			require.ErrorIs(t, err, errLimited)
		case 302:
			require.Error(t, err)
		default:
			require.NoError(t, err)
			require.NotEmpty(t, b)
		}
	}
}

func TestSamples(t *testing.T) {
	dir := os.Getenv("PACKAGE_SAMPLES")
	if dir == "" {
		t.Skip("local public metadata samples")
	}
	for f, x := range map[string]target{"net8": {"dotnet", "8.0", true}, "node": {"nodejs", "nodejs", true}, "py": {"pypi", "django", true}, "npm": {"npm", "express", true}} {
		b, e := os.ReadFile(filepath.Join(dir, f+".json"))
		require.NoError(t, e)
		rows, e := x.parse(b)
		require.NoError(t, e, f)
		require.Greater(t, len(rows), 40)
		t.Log(f, len(rows))
	}
	b, e := os.ReadFile(filepath.Join(dir, "net.json"))
	require.NoError(t, e)
	ch, e := channels(b)
	require.NoError(t, e)
	require.NotEmpty(t, ch)
}

func TestPublication(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("no test database")
	}
	ctx := context.Background()
	pool, err := db.NewPool(ctx, url)
	require.NoError(t, err)
	defer pool.Close()
	require.Equal(t, "tiger2go_test", pool.Config().ConnConfig.Database)
	require.NoError(t, db.Migrate(url, "../../migrations"))
	jobs, err := discover(ctx, pool)
	require.NoError(t, err)
	require.NotEmpty(t, jobs)
	x := task{target{"npm", "express", true}, ""}
	require.NoError(t, register(ctx, pool, []target{x.target}, true))
	send := func(r []release, tag string) error {
		return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return record(ctx, tx, x, r, tag) })
	}
	rows, e := x.parse([]byte(example))
	require.NoError(t, e)
	require.NoError(t, send(rows, "rev"))
	require.NoError(t, register(ctx, pool, []target{{"npm", "another", true}}, false))
	x.Etag = "rev"
	require.NoError(t, send(nil, "rev"))
	require.Error(t, send(rows[:1], "bad"))
	var ok bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(c.size=2 AND c.etag='rev' AND c.failures=0 AND p.missing_at IS NULL) FROM public.package_releases p JOIN public.release_collection_state c USING(source,target) WHERE p.source='npm' AND p.target='express'`).Scan(&ok))
	require.True(t, ok)
	c := &http.Client{Transport: transport(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 429, Body: http.NoBody}, nil
	})}
	require.ErrorIs(t, collect(ctx, pool, c, x), errLimited)
	require.NoError(t, pool.QueryRow(ctx, `SELECT failures=1 AND size=2 AND issue='rate limit' AND next_at>now() FROM public.release_collection_state WHERE source='npm' AND target='express'`).Scan(&ok))
	require.True(t, ok)
	require.NoError(t, send(nil, "rev"))
	// Isolate the rollback check from other tests using this same database.
	script, e := os.ReadFile("../../migrations/20261222204000_package_releases.sql")
	require.NoError(t, e)
	tx, e := pool.Begin(ctx)
	require.NoError(t, e)
	_, e = tx.Exec(ctx, strings.Split(string(script), "-- +goose Down")[1])
	require.NoError(t, e)
	require.NoError(t, tx.Rollback(ctx))
}
