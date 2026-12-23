package packages

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// No public endpoint or credentials. The console sends a fixed readiness
// marker over Fly's private network only after validation and cache checks.
func consoleReady(ctx context.Context) bool {
	d := net.Dialer{Timeout: 3 * time.Second}
	c, err := d.DialContext(ctx, "tcp6", "tigerblue-console.internal:9088")
	if err != nil {
		return false
	}
	defer func() { _ = c.Close() }()
	if c.SetReadDeadline(time.Now().Add(3*time.Second)) != nil {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(c, 32))
	return err == nil && string(b) == "release-reader-2-ready\n"
}

var enterpriseProviders = []string{"maven", "nuget", "github", "vendor"}
var caps = map[string]int{"maven": 256, "nuget": 128, "github": 50, "vendor": 10}

func baseline(source string) []target {
	var names []string
	switch source {
	case "maven":
		names = strings.Fields("org.apache.logging.log4j:log4j-core org.springframework:spring-core org.springframework:spring-web org.springframework:spring-webmvc com.fasterxml.jackson.core:jackson-databind org.apache.struts:struts2-core org.apache.tomcat:tomcat-catalina org.apache.tomcat.embed:tomcat-embed-core")
	case "nuget":
		names = strings.Fields("newtonsoft.json microsoft.entityframeworkcore microsoft.aspnetcore.mvc microsoft.aspnetcore.authentication.jwtbearer system.text.json microsoft.data.sqlclient")
	case "github":
		for name := range repositories {
			names = append(names, name)
		}
	case "vendor":
		for name := range vendors {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var items []target
	for _, name := range names {
		items = append(items, target{source, name, true})
	}
	return items
}

// Bound each advisory sample before unnesting. Maven coordinates are case
// sensitive. NuGet registration IDs are canonicalized in the client.
const enterpriseDiscovery = `
WITH recent AS MATERIALIZED (
 SELECT aliases,package_names,published FROM public.osv_vulns
 WHERE withdrawn IS NULL AND ecosystem=$1 ORDER BY modified DESC LIMIT 1500
), github AS MATERIALIZED (
 SELECT ecosystems,cve_id,package_names,published FROM public.ghsa_advisories
 WHERE withdrawn IS NULL ORDER BY updated DESC LIMIT 1500
), signals AS (
 SELECT n AS pkg,a AS cve,published FROM recent
 CROSS JOIN LATERAL unnest(aliases) a CROSS JOIN LATERAL unnest(package_names) n WHERE a LIKE 'CVE-%'
 UNION ALL
 SELECT n,cve_id,published FROM github CROSS JOIN LATERAL unnest(package_names) n
 WHERE cardinality(ecosystems)=1 AND lower(ecosystems[1])=lower($1) AND cve_id IS NOT NULL
)
SELECT pkg,bool_or(k.cve_id IS NOT NULL) FROM signals s
LEFT JOIN public.cve_kev k ON k.cve_id=s.cve AND k.withdrawn_at IS NULL
WHERE length(pkg) BETWEEN 1 AND 214 GROUP BY pkg
ORDER BY 2 DESC,max(published) DESC NULLS LAST,pkg LIMIT 1500`

func selectTargets(ctx context.Context, pool *pgxpool.Pool, source string, limit int) ([]target, error) {
	items := baseline(source)
	if limit <= len(items) || source == "github" || source == "vendor" {
		return items, nil
	}
	eco := map[string]string{"maven": "Maven", "nuget": "NuGet"}[source]
	short, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	rows, err := pool.Query(short, enterpriseDiscovery, eco)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	for _, item := range items {
		seen[item.Name] = true
	}
	for rows.Next() {
		t := target{Source: source}
		if err = rows.Scan(&t.Name, &t.High); err != nil {
			return nil, err
		}
		if source == "nuget" {
			t.Name = strings.ToLower(t.Name)
		}
		if len(items) < limit && !seen[t.Name] && t.endpoint() != "" {
			items = append(items, t)
			seen[t.Name] = true
		}
	}
	return items, rows.Err()
}

type progress struct{ Total, Current int }

func (p progress) healthy() bool { return p.Total > 0 && p.Current*5 >= p.Total*4 }

// Do not start two providers in the same interval. Give every active
// provider its own retry path even if an earlier source becomes unhealthy.
func stageLimits(active []string, stats map[string]progress) map[string]int {
	limits := map[string]int{}
	advance := true
	for _, s := range active {
		p := stats[s]
		if p.Total > 0 {
			limits[s] = p.Total
		} else if advance {
			limits[s] = len(baseline(s))
		}
		advance = advance && p.healthy()
	}
	if advance {
		for _, s := range active {
			limits[s] = min(caps[s], stats[s].Total+32)
		}
	}
	return limits
}

func enterpriseCycle(ctx context.Context, pool *pgxpool.Pool, c *http.Client, active []string, next map[string]time.Time) {
	if !consoleReady(ctx) {
		slog.Info("Enterprise releases waiting for validated console")
		return
	}
	rows, err := pool.Query(ctx, `SELECT source,count(*),count(*) FILTER(WHERE failures=0 AND issue IS NULL
 AND checked_at BETWEEN now()-CASE WHEN priority THEN interval '12 hours' ELSE interval '36 hours' END AND now()
 AND size>0 AND tb_history IS NOT NULL)
 FROM public.release_collection_state WHERE enabled AND source=ANY($1) GROUP BY source`, active)
	if err != nil {
		slog.Warn("Enterprise release checkpoints unavailable")
		return
	}
	stats := map[string]progress{}
	for rows.Next() {
		var source string
		var p progress
		if rows.Scan(&source, &p.Total, &p.Current) != nil {
			rows.Close()
			return
		}
		stats[source] = p
	}
	if rows.Err() != nil {
		return
	}
	limits := stageLimits(active, stats)
	for _, s := range active {
		n := limits[s]
		if n == 0 {
			continue
		}
		if time.Now().After(next[s]) || stats[s].Total == 0 {
			targets, selectErr := selectTargets(ctx, pool, s, n)
			if selectErr != nil || len(targets) == 0 || register(ctx, pool, targets, true) != nil {
				slog.Warn("Enterprise selection deferred", "provider", s)
			} else {
				next[s] = time.Now().Add(6 * time.Hour)
				if len(targets) == n && n < caps[s] {
					next[s] = time.Now().Add(20 * time.Minute)
				}
				slog.Info("Enterprise release cohort", "provider", s, "selected", len(targets), "previous", stats[s].Total, "fresh", stats[s].Current)
			}
		}
		// Serve bounded fair batches even when a provider is slow.
		batch, cancel := context.WithTimeout(ctx, 100*time.Second)
		refresh(batch, pool, c, s)
		cancel()
	}
}

// Stay clear of the hourly exploitation scan. Never catch up missed cycles
// with simultaneous requests. The first pass checks the gate at startup.
func enterpriseLoop(ctx context.Context, pool *pgxpool.Pool, c *http.Client) {
	if os.Getenv("TIGERFETCH_ENTERPRISE") != "staged" {
		return
	}
	var active []string
	for _, s := range enterpriseProviders {
		if os.Getenv("TIGERFETCH_"+strings.ToUpper(s)) != "off" {
			active = append(active, s)
		}
	}
	if len(active) == 0 {
		return
	}
	next := map[string]time.Time{}
	if !consoleReady(ctx) {
		slog.Info("Enterprise releases waiting for validated console")
	}
	for ctx.Err() == nil {
		now := time.Now().UTC()
		wait := time.Hour
		for _, m := range []int{1, 13, 24, 50} {
			start := now.Truncate(time.Hour).Add(time.Minute * time.Duration(m))
			if !start.After(now) {
				start = start.Add(time.Hour)
			}
			wait = min(wait, start.Sub(now))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		cycle, cancel := context.WithTimeout(ctx, 8*time.Minute)
		enterpriseCycle(cycle, pool, c, active, next)
		cancel()
	}
}
