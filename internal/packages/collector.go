package packages

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Only external advisories contribute names. Pair GitHub ecosystems with the
// package in the same vulnerability object, never with a parallel array.
const discovery = `
WITH known AS (SELECT array_agg(cve_id) AS ids FROM public.cve_kev WHERE withdrawn_at IS NULL),
signals AS (
 SELECT lower(o.ecosystem) AS provider, n AS pkg, o.published AS pub,
 o.aliases && k.ids AS active
 FROM public.osv_vulns o CROSS JOIN known k CROSS JOIN LATERAL unnest(o.package_names) n
 WHERE o.ecosystem IN ('npm','PyPI') AND o.withdrawn IS NULL AND EXISTS
  (SELECT 1 FROM unnest(o.aliases) a WHERE a LIKE 'CVE-%')
 UNION ALL
 SELECT lower(v->'package'->>'ecosystem'),v->'package'->>'name',g.published,g.cve_id=ANY(k.ids)
 FROM public.ghsa_advisories g CROSS JOIN known k
 CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(g.vulnerabilities)='array' THEN g.vulnerabilities ELSE '[]' END) v
 WHERE g.withdrawn IS NULL AND g.cve_id IS NOT NULL AND g.advisory_type IS DISTINCT FROM 'malware'
 AND lower(v->'package'->>'ecosystem') IN ('npm','pip','pypi')
)
SELECT provider, lower(pkg), coalesce(bool_or(active),false) AS kev
FROM signals WHERE length(pkg) BETWEEN 1 AND 214
GROUP BY provider,lower(pkg) ORDER BY kev DESC,max(pub) DESC NULLS LAST,provider,lower(pkg)`

func budget() int {
	n, err := strconv.Atoi(os.Getenv("TIGERFETCH_PACKAGES_PER_REGISTRY"))
	if err != nil || n < 16 || n > 1000 {
		return 256
	}
	return n
}

func discover(ctx context.Context, pool *pgxpool.Pool) ([]target, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	rows, err := pool.Query(ctx, discovery)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var targets []target
	counts := map[string]int{}
	seen := map[string]bool{}
	maxNames := budget()
	add := func(t target) {
		k := t.Source + ":" + t.Name
		if !seen[k] && counts[t.Source] < maxNames && t.endpoint() != "" {
			targets = append(targets, t)
			counts[t.Source]++
			seen[k] = true
		}
	}
	for _, s := range strings.Fields("django flask fastapi requests urllib3 pillow numpy cryptography setuptools pip jinja2 pyyaml aiohttp werkzeug sqlalchemy") {
		add(target{"pypi", s, true})
	}
	for _, s := range strings.Fields("express lodash axios react next webpack vite typescript jquery jsonwebtoken qs minimist @angular/core @babel/core semver") {
		add(target{"npm", s, true})
	}
	for rows.Next() {
		var t target
		if err = rows.Scan(&t.Source, &t.Name, &t.High); err != nil {
			return nil, err
		}
		if t.Source == "pip" {
			t.Source = "pypi"
		}
		if t.Source == "pypi" {
			t.Name = canon(t.Name)
		}
		add(t)
	}
	return targets, rows.Err()
}

func register(ctx context.Context, pool *pgxpool.Pool, targets []target) error {
	data, err := json.Marshal(targets)
	if err != nil {
		return err
	}
	_, err = pool.Exec(ctx, `WITH selected AS (
 SELECT "Source" AS s,"Name" AS n,"High" AS h FROM jsonb_to_recordset($1::jsonb) x("Source" text,"Name" text,"High" boolean)
 ), disabled AS (
 UPDATE public.release_collection_state SET enabled=false WHERE enabled AND source IN(SELECT s FROM selected)
 AND (source,target) NOT IN(SELECT s,n FROM selected))
 INSERT INTO public.release_collection_state AS c(source,target,priority)
 SELECT s,n,h FROM selected ON CONFLICT(source,target) DO UPDATE
 SET enabled=true,priority=excluded.priority,next_at=CASE WHEN NOT c.enabled OR (excluded.priority AND NOT c.priority) THEN now() ELSE c.next_at END`, data)
	return err
}

type task struct {
	target
	Etag string
}

func record(ctx context.Context, tx pgx.Tx, t task, rows []release, etag string) error {
	var old int
	var current string
	err := tx.QueryRow(ctx, `SELECT size,coalesce(etag,'') FROM public.release_collection_state WHERE source=$1 AND target=$2 AND enabled FOR UPDATE`, t.Source, t.Name).Scan(&old, &current)
	if err != nil {
		return err
	}
	if current != t.Etag {
		return errInvalid
	}
	size := len(rows)
	if rows == nil {
		if old == 0 || etag == "" || current != etag {
			return errInvalid
		}
		size = old
	} else {
		if size == 0 || size*10 < old*8 {
			return errInvalid
		}
		data, err := json.Marshal(rows)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `WITH batch AS (
 SELECT * FROM jsonb_to_recordset($3::jsonb) AS x(name text,version text,url text,purl text,date timestamptz,pre boolean,deprecated boolean,withdrawn boolean,latest boolean)
 ), missing AS (
 UPDATE public.package_releases SET missing_at=now() WHERE source=$1 AND target=$2 AND missing_at IS NULL
 AND (package_name,version) NOT IN (SELECT name,version FROM batch))
 INSERT INTO public.package_releases(source,target,package_name,version,purl,published_at,source_url,prerelease,deprecated,withdrawn,metadata)
 SELECT $1,$2,name,version,purl,date,url,pre,deprecated,withdrawn,jsonb_build_object('latest',latest) FROM batch
 ON CONFLICT(source,target,package_name,version) DO UPDATE SET
 last_seen_at=now(),missing_at=NULL,published_at=excluded.published_at,source_url=excluded.source_url,purl=excluded.purl,
 prerelease=excluded.prerelease,deprecated=excluded.deprecated,withdrawn=excluded.withdrawn,metadata=excluded.metadata`, t.Source, t.Name, data)
		if err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE public.release_collection_state SET
 checked_at=now(),attempted_at=now(),changed_at=CASE WHEN $5 THEN now() ELSE changed_at END,issue=NULL,failures=0,
 size=$3,etag=$4,next_at=now()+CASE WHEN priority THEN interval '6 hours' ELSE interval '24 hours' END
 WHERE source=$1 AND target=$2`, t.Source, t.Name, size, etag, rows != nil)
	return err
}

func collect(ctx context.Context, pool *pgxpool.Pool, c *http.Client, t task) error {
	data, etag, e := get(ctx, c, t.endpoint(), t.Etag)
	issue := "fetch"
	var rows []release
	if e == nil && data != nil {
		issue = "metadata"
		rows, e = t.parse(data)
	}
	if e == nil {
		issue = "publication"
		e = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			return record(ctx, tx, t, rows, etag)
		})
	}
	if e == nil {
		return nil
	}
	if errors.Is(e, errLimited) {
		issue = "rate limit"
	}
	_, err := pool.Exec(ctx, `UPDATE public.release_collection_state SET attempted_at=now(),failures=failures+1,issue=$3,
 next_at=now()+interval '1 hour' * (1 << least(failures,4))
 WHERE source=$1 AND target=$2`, t.Source, t.Name, issue)
	if err != nil {
		return err
	}
	return e
}

func refresh(ctx context.Context, pool *pgxpool.Pool, c *http.Client, source string) {
	rows, err := pool.Query(ctx, `SELECT target,priority,coalesce(etag,'') FROM public.release_collection_state
 WHERE enabled AND source=$1 AND next_at<=now() ORDER BY priority DESC,next_at,target LIMIT 1000`, source)
	if err != nil {
		slog.Warn("Release schedule unavailable", "provider", source)
		return
	}
	tasks, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (task, error) {
		t := task{target: target{Source: source}}
		e := row.Scan(&t.Name, &t.High, &t.Etag)
		return t, e
	})
	if err != nil || len(tasks) == 0 {
		return
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	failed, ok, consecutive := 0, 0, 0
	for _, t := range tasks {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		one, cancel := context.WithTimeout(ctx, 50*time.Second)
		e := collect(one, pool, c, t)
		cancel()
		if e != nil {
			failed++
			consecutive++
			if errors.Is(e, errLimited) || consecutive >= 5 {
				break
			}
		} else {
			ok++
			consecutive = 0
		}
	}
	slog.Info("Package release refresh", "provider", source, "published", ok, "failed", failed, "due", len(tasks))
}

// Run shares only the existing pool and cancellation context. A slow or
// unavailable registry never blocks another provider or the lifecycle job.
func Run(ctx context.Context, pool *pgxpool.Pool) {
	c := &http.Client{Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	group := make(chan struct{}, 4)
	ready := make(chan struct{})
	for _, source := range []string{"nodejs", "dotnet", "pypi", "npm"} {
		go func() {
			defer func() { group <- struct{}{} }()
			if source == "npm" {
				select {
				case <-ready:
				case <-ctx.Done():
					return
				}
			}
			var next time.Time
			for ctx.Err() == nil {
				if time.Now().After(next) {
					var targets []target
					var err error
					switch source {
					case "nodejs":
						targets = []target{{"nodejs", "nodejs", true}}
					case "dotnet":
						var b []byte
						b, _, err = get(ctx, c, netRoot+"releases-index.json", "")
						if err == nil {
							targets, err = channels(b)
						}
					case "pypi":
						targets, err = discover(ctx, pool)
					}
					if err == nil && len(targets) > 0 {
						err = register(ctx, pool, targets)
					}
					if source == "pypi" && next.IsZero() {
						close(ready)
						next = time.Now()
					}
					if err == nil {
						next = time.Now().Add(6 * time.Hour)
					} else {
						slog.Warn("Release discovery deferred", "provider", source)
					}
				}
				refresh(ctx, pool, c, source)
				select {
				case <-ctx.Done():
					return
				case <-time.After(15 * time.Minute):
				}
			}
		}()
	}
	for range 4 {
		<-group
	}
}
