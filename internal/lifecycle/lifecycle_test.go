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
	require.Greater(t, len(p.Records), 3000)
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
		record := p.Records[0]
		record.Product = item.Name
		p.Records = append(p.Records, record)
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
	fewer.Records = p.Records[:11]
	require.NoError(t, send(fewer))
	require.NoError(t, send(fewer))
	check(11, 14)
	require.NoError(t, send(p))
	check(12, 15)
	p.Records[0].Version = "4.2"
	require.NoError(t, send(p))
	require.NoError(t, send(p))
	check(12, 15)
	first := p.Records
	p.Records = p.Records[:11]
	require.NoError(t, send(p))
	var active, olderCount, missing int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FILTER (WHERE withdrawn_at IS NULL AND superseded_at IS NULL),count(superseded_at),count(withdrawn_at) FROM public.software_releases").Scan(&active, &olderCount, &missing))
	require.Equal(t, []int{11, 1, 1}, []int{active, olderCount, missing})
	p.Records = first
	require.NoError(t, send(p))
	p.Products[0].Label = "Do not publish"
	p.Records = p.Records[:2]
	require.Error(t, send(p))
	check(12, 15)
	var complete bool
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*)=12 AND bool_and(r.last_seen_at=c.checked_at AND r.generated_at=c.generated_at AND r.publication_size=12) FROM public.software_releases r JOIN public.software_lifecycles c USING(product) WHERE r.withdrawn_at IS NULL AND r.superseded_at IS NULL").Scan(&complete))
	require.True(t, complete)
	fewer.Total = 2
	fewer.Products = p.Products[:2]
	require.Error(t, send(fewer))
	check(12, 15)
}

func TestReleaseProjection(t *testing.T) {
	now := fixture(t).Generated
	for _, test := range []struct {
		latest string
		count  int
		link   bool
	}{
		{`null`, 0, false}, {`{"name":""}`, 0, false},
		{`{"name":"4.0.1","date":"2026-04-01","link":"https://example.org/release"}`, 1, true},
		{`{"name":"4.0.2","link":"https://user@example.org"}`, 1, false},
		{`{"name":"4.0.3","link":"javascript:bad"}`, 1, false},
		{`{"name":"4.0.1","date":"2026-02-31"}`, -1, false},
		{`{"name":" 4.0.1"}`, -1, false},
	} {
		res, err := parse(strings.NewReader(strings.Replace(sample, `{"name":"unused"}`, test.latest, 1)), now)
		if test.count < 0 {
			require.Error(t, err)
			continue
		}
		require.NoError(t, err)
		require.Len(t, res.Records, test.count)
		if test.count > 0 {
			require.Equal(t, test.link, res.Records[0].URL != nil)
			require.Equal(t, "db", res.Records[0].Product)
			require.Equal(t, "4", res.Records[0].Branch)
		}
	}
}
