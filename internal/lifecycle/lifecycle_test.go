package lifecycle

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"tiger2go/internal/db"
)

const sample = `{"schema_version":"1.2.1","generated_at":"2026-11-05T00:00:00Z","total":1,"result":[{"name":"db","label":"DB","versionCommand":"ignore","releases":[{"name":"4","releaseDate":"2024-06-07","isEol":false,"eolFrom":null,"isLts":true,"latest":{"name":"unused"}}]}]}`

func fixture(t *testing.T) publication {
	t.Helper()
	p, err := parse(strings.NewReader(sample), time.Date(2026, 11, 5, 1, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	return p
}
func TestProjection(t *testing.T) {
	p := fixture(t)
	r := p.Products[0].Releases[0]
	require.Nil(t, r.End)
	require.True(t, r.LTS)
	encoded, err := json.Marshal(p)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "ignore")
	require.NotContains(t, string(encoded), "unused")
	for _, pair := range [][2]string{{"1.2.1", "2.0.0"}, {"2026-11", "2026-10"}, {"2026-11", "2026-12"}, {"06-07", "06-31"}, {`"total":1`, `"total":2`}, {"false", "null"}, {"db", "../db"}, {"db", ""}} {
		_, err := parse(strings.NewReader(strings.Replace(sample, pair[0], pair[1], 1)), p.Generated)
		require.Error(t, err, pair)
	}
	dup := p
	dup.Products[0].Releases = append(dup.Products[0].Releases, r)
	b, err := json.Marshal(dup)
	require.NoError(t, err)
	_, err = parse(strings.NewReader(string(b)), p.Generated)
	require.Error(t, err)
}

// Optional integration against a downloaded public catalogue for release QA.
func TestSource(t *testing.T) {
	if os.Getenv("CHECK_LIFECYCLE_SAMPLE") == "" {
		t.Skip("no public fixture requested")
	}
	f, err := os.Open(os.Getenv("CHECK_LIFECYCLE_SAMPLE"))
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	p, err := parse(f, time.Now())
	require.NoError(t, err)
	require.Greater(t, p.Total, 300)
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
	p := fixture(t)
	for i := 1; i < 12; i++ {
		item := p.Products[0]
		item.Name = fmt.Sprintf("db-%d", i)
		p.Products = append(p.Products, item)
	}
	p.Total = len(p.Products)
	send := func(p publication) error {
		return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return publish(ctx, tx, p) })
	}
	check := func(active, history int) {
		t.Helper()
		var a, h int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM public.software_lifecycles WHERE NOT withdrawn").Scan(&a))
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM public.software_lifecycle_history").Scan(&h))
		require.Equal(t, active, a)
		require.Equal(t, history, h)
	}
	require.NoError(t, send(p))
	require.NoError(t, send(p))
	check(12, 12)
	older := p
	p.Generated = p.Generated.Add(time.Hour)
	p.Products[0].Label = "Revised"
	require.NoError(t, send(p))
	require.Error(t, send(older))
	check(12, 13)
	fewer := p
	fewer.Total = 11
	fewer.Products = p.Products[:11]
	require.NoError(t, send(fewer))
	require.NoError(t, send(fewer))
	check(11, 14)
	require.NoError(t, send(p))
	check(12, 15)
	fewer.Total = 2
	fewer.Products = p.Products[:2]
	require.Error(t, send(fewer))
	check(12, 15)
}
