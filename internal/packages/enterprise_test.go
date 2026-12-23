package packages

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"tiger2go/internal/db"
)

func TestEnterpriseSamples(t *testing.T) {
	dir := os.Getenv("ENTERPRISE_SAMPLES")
	if dir == "" {
		t.Skip("optional public metadata")
	}
	for f, x := range map[string]target{
		"grafana": {"github", "grafana/grafana", true},
		"central": {"maven", "org.apache.logging.log4j:log4j-core", true}, "nuget": {"nuget", "newtonsoft.json", true}, "github": {"github", "hashicorp/vault", true},
		"go": {"vendor", "go", true}, "pg": {"vendor", "postgresql", true}, "gitindex": {"vendor", "git", true}, "jenkinshtml": {"vendor", "jenkins", true}, "mongofull": {"vendor", "mongodb", true},
	} {
		t.Run(f, func(t *testing.T) {
			b, e := os.ReadFile(filepath.Join(dir, f))
			require.NoError(t, e)
			var records []release
			switch x.Source {
			case "github":
				records, _, e = x.githubPage(b)
			case "vendor":
				records, e = x.parse(b)
			default:
				records, _, e = x.pages(context.Background(), &http.Client{}, b, "")
			}
			require.NoError(t, e)
			require.Greater(t, len(records), 10)
			t.Log(len(records))
		})
	}
}

func TestEnterpriseBoundaries(t *testing.T) {
	for _, x := range []target{{"maven", "../a:b", false}, {"maven", "g:a:b", false}, {"nuget", "../b", false}, {"github", "fake/repo", true}, {"vendor", "internal", false}} {
		require.Empty(t, x.endpoint())
	}
	for _, source := range enterpriseProviders {
		for _, x := range baseline(source) {
			require.NotEmpty(t, x.endpoint())
		}
	}
	x := target{"maven", "Example.Group:Artifact", false}
	const data = `{"response":{"numFound":1,"start":0,"docs":[{"g":"Example.Group","a":"Artifact","v":"1.0.Final","timestamp":1600000000000,"repositoryId":"central"}]}}`
	records, tag, err := x.pages(context.Background(), nil, []byte(data), "")
	require.NoError(t, err)
	require.Len(t, records, 1)
	require.False(t, records[0].Pre)
	require.Equal(t, "pkg:maven/Example.Group/Artifact@1.0.Final", records[0].PURL)
	records, _, err = x.pages(context.Background(), nil, []byte(data), tag)
	require.NoError(t, err)
	require.Nil(t, records)
	for _, b := range []string{strings.ReplaceAll(data, "Artifact", "artifact"), strings.ReplaceAll(data, "Found\":1", "Found\":2"), strings.ReplaceAll(data, "central", "external")} {
		_, _, err = x.pages(context.Background(), nil, []byte(b), "")
		require.Error(t, err)
	}
	x = target{"github", "hashicorp/vault", true}
	const gh = `[{"html_url":"https://github.com/hashicorp/vault/releases/tag/v1.0.0","tag_name":"v1.0.0","published_at":"2025-01-01T01:01:01Z","draft":false,"prerelease":true}]`
	records, _, err = x.pages(context.Background(), nil, []byte(gh), "")
	require.NoError(t, err)
	require.True(t, records[0].Pre)
	require.Equal(t, "1.0.0", records[0].Version)
	_, _, err = x.githubPage([]byte(strings.ReplaceAll(gh, "github.com", "invalid.org")))
	require.Error(t, err)
	_, err = target{"vendor", "git", true}.parse([]byte("<html>blocked</html>"))
	require.Error(t, err)
}

func TestGitHubReleaseBuildLabels(t *testing.T) {
	x := target{"github", "grafana/grafana", true}
	const doc = `[{"html_url":"https://github.com/grafana/grafana/releases/tag/v1.2.3%2Bsecurity-01","tag_name":"v1.2.3+security-01","draft":false,"prerelease":false,"published_at":"2024-01-01T00:00:00Z"}]`
	for _, link := range []string{doc, strings.ReplaceAll(doc, "%2B", "+")} {
		rows, _, err := x.pages(context.Background(), nil, []byte(link), "")
		require.NoError(t, err)
		require.Len(t, rows, 1)
		require.Equal(t, "1.2.3+security-01", rows[0].Version)
		require.Equal(t, "https://github.com/grafana/grafana/releases/tag/v1.2.3+security-01", rows[0].URL)
		require.True(t, rows[0].Pre, "non-standard vendor builds require review")
	}
	for _, other := range []string{"%2F", "%20", "%252B", "?tag=", "#"} {
		_, _, err := x.githubPage([]byte(strings.ReplaceAll(doc, "%2B", other)))
		require.ErrorIs(t, err, errInvalid)
	}
}

func TestNuGetPages(t *testing.T) {
	x := target{"nuget", "demo", true}
	const doc = `{"@id":"https://api.nuget.org/v3/registration5-gz-semver2/demo/index.json","count":1,"items":[{"@id":"https://api.nuget.org/v3/registration5-gz-semver2/demo/page/1.0.0/1.0.0.json","lower":"1.0.0","upper":"1.0.0","count":1}]}`
	const page = `{"@id":"https://api.nuget.org/v3/registration5-gz-semver2/demo/page/1.0.0/1.0.0.json","lower":"1.0.0","upper":"1.0.0","count":1,"items":[{"catalogEntry":{"id":"Demo","version":"1.0.0","published":"1900-01-01T00:00:00Z","deprecation":{"reasons":["Legacy"]}}}]}`
	rows, err := x.nuget([]byte(doc), func(_ string) ([]byte, error) { return []byte(page), nil })
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.True(t, rows[0].Withdrawn && rows[0].Deprecated && rows[0].Date == nil)
	_, err = x.nuget([]byte(strings.ReplaceAll(doc, "demo/page", "x/page")), nil)
	require.Error(t, err)
	_, err = x.nuget([]byte(doc), func(_ string) ([]byte, error) { return nil, errLimited })
	require.ErrorIs(t, err, errLimited)
	_, err = x.nuget([]byte(doc), func(_ string) ([]byte, error) { return []byte(strings.ReplaceAll(page, "Demo", "Different")), nil })
	require.Error(t, err)
}

func TestStaging(t *testing.T) {
	s := map[string]progress{}
	limits := stageLimits(enterpriseProviders, s)
	require.Len(t, limits, 1)
	require.Positive(t, limits["maven"])
	s["maven"] = progress{10, 7}
	require.Zero(t, stageLimits(enterpriseProviders, s)["nuget"])
	s["maven"] = progress{10, 8}
	limits = stageLimits(enterpriseProviders, s)
	require.Positive(t, limits["nuget"])
	require.Zero(t, limits["github"])
	for k, n := range caps {
		s[k] = progress{n, n}
	}
	require.Equal(t, caps, stageLimits(enterpriseProviders, s))
	s["nuget"] = progress{128, 0}
	require.Positive(t, stageLimits(enterpriseProviders, s)["vendor"])
}

func TestEnterpriseSQL(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("no test database")
	}
	ctx := context.Background()
	pool, err := db.NewPool(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()
	require.Equal(t, "tiger2go_test", pool.Config().ConnConfig.Database)
	require.NoError(t, db.Migrate(dsn, "../../migrations"))
	for _, s := range []string{"maven", "nuget"} {
		items, e := selectTargets(ctx, pool, s, caps[s])
		require.NoError(t, e)
		require.NotEmpty(t, items)
	}
	tx, e := pool.Begin(ctx)
	require.NoError(t, e)
	defer func() { _ = tx.Rollback(ctx) }()
	script, e := os.ReadFile("../../migrations/20261223155000_enterprise_sources.sql")
	require.NoError(t, e)
	down := strings.Split(string(script), "-- +goose Down")[1]
	_, e = tx.Exec(ctx, "SAVEPOINT before_down")
	require.NoError(t, e)
	_, e = tx.Exec(ctx, down)
	require.NoError(t, e)
	_, e = tx.Exec(ctx, "ROLLBACK TO before_down")
	require.NoError(t, e)
	for _, s := range enterpriseProviders {
		_, e = tx.Exec(ctx, "INSERT INTO public.release_collection_state(source,target,priority) VALUES($1,'fixture',false)", s)
		require.NoError(t, e)
	}
	_, e = tx.Exec(ctx, down)
	require.Error(t, e)
}
