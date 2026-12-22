// Package lifecycle publishes public endoflife.date product support cycles.
// The collector never receives inventory or chooses products on behalf of users.
package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const source = "https://endoflife.date/api/v1/products/full"
const limit = 16 << 20

var slug = regexp.MustCompile("^[a-z0-9_-]{1,96}$")

// Use the provider's field names, omitting commands, arbitrary links,
// custom data and future fields. Separate observed releases before publication.
type release struct {
	Latest      *latest `json:"latest,omitempty"`
	Name        string  `json:"name"`
	Label       string  `json:"label"`
	Date        string  `json:"releaseDate"`
	ActiveEnd   *string `json:"eoasFrom"`
	End         *string `json:"eolFrom"`
	ExtendedEnd *string `json:"eoesFrom"`
	EOL         *bool   `json:"isEol"`
	EOAS        *bool   `json:"isEoas"`
	LTS         bool    `json:"isLts"`
}
type identifier struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}
type product struct {
	Name        string       `json:"name"`
	Label       string       `json:"label"`
	Aliases     []string     `json:"aliases"`
	Identifiers []identifier `json:"identifiers"`
	Labels      struct {
		End string `json:"eol"`
	} `json:"labels"`
	Links struct {
		Policy string `json:"releasePolicy"`
	} `json:"links"`
	Releases []release `json:"releases"`
}
type publication struct {
	Records   []observation `json:"-"`
	Schema    string        `json:"schema_version"`
	Generated time.Time     `json:"generated_at"`
	Total     int           `json:"total"`
	Products  []product     `json:"result"`
}

func parse(body io.Reader, now time.Time) (publication, error) {
	var p publication
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return p, err
	}
	if len(data) > limit {
		return p, errors.New("lifecycle response exceeds limit")
	}
	if err = json.Unmarshal(data, &p); err != nil {
		return p, err
	}
	age := now.Sub(p.Generated)
	if !strings.HasPrefix(p.Schema, "1.") || p.Total != len(p.Products) || p.Total < 1 || p.Total > 10000 || age < -10*time.Minute || age > 72*time.Hour {
		return p, errors.New("invalid, stale or incomplete lifecycle publication")
	}
	seen := map[string]bool{}
	for _, item := range p.Products {
		if !slug.MatchString(item.Name) || seen[item.Name] || item.Label == "" || len(item.Releases) < 1 || len(item.Releases) > 2000 {
			return p, errors.New("invalid or duplicate lifecycle product")
		}
		seen[item.Name] = true
		cycles := map[string]bool{}
		for _, r := range item.Releases {
			if r.Name == "" || cycles[r.Name] || r.EOL == nil || len(r.Name) > 160 {
				return p, errors.New("invalid or duplicate lifecycle branch")
			}
			cycles[r.Name] = true
			for _, d := range []*string{&r.Date, r.End, r.ActiveEnd, r.ExtendedEnd} {
				if d != nil {
					if _, err := time.Parse(time.DateOnly, *d); err != nil {
						return p, errors.New("invalid lifecycle date")
					}
				}
			}
		}
	}
	if err := p.project(); err != nil {
		return p, err
	}
	return p, nil
}

func fetch(ctx context.Context, client *http.Client) (publication, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return publication{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "TigerFetch/1 (software lifecycle)")
	res, err := client.Do(req)
	if err != nil {
		return publication{}, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return publication{}, fmt.Errorf("lifecycle HTTP %d", res.StatusCode)
	}
	return parse(res.Body, time.Now())
}

// Serialize publication across overlapping restarts. Capture changed product
// snapshots (including removals) before the same transaction replaces current.
func publish(ctx context.Context, tx pgx.Tx, p publication) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(734582913)"); err != nil {
		return err
	}
	var ok bool
	err := tx.QueryRow(ctx, `SELECT coalesce(max(generated_at) <= $1, true)
 AND count(*) FILTER (WHERE NOT withdrawn)*9 <= $2::bigint*10
 FROM public.software_lifecycles`, p.Generated, p.Total).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("refusing older or reduced lifecycle publication")
	}
	payload, err := json.Marshal(p.Products)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `WITH incoming AS (
   SELECT item->>'name' AS product, item - 'name' AS details
   FROM jsonb_array_elements($1::jsonb) item
 ), snapshot AS (
   SELECT coalesce(i.product,c.product) AS product, coalesce(i.details,c.details) AS details,
     i.product IS NULL AS withdrawn,
     (c.details IS DISTINCT FROM i.details OR c.withdrawn) AS changed
   FROM incoming i FULL JOIN public.software_lifecycles c USING(product)
   WHERE i.product IS NOT NULL OR NOT c.withdrawn
 ), recorded AS (
   INSERT INTO public.software_lifecycle_history(product,observed_at,generated_at,withdrawn,details)
   SELECT product,now(),$2,withdrawn,details FROM snapshot WHERE changed
 )
 INSERT INTO public.software_lifecycles(product,details,generated_at,checked_at,publication_size,withdrawn)
 SELECT product,details,$2,now(),$3,withdrawn FROM snapshot
 ON CONFLICT(product) DO UPDATE SET details=excluded.details,generated_at=excluded.generated_at,
 checked_at=excluded.checked_at,publication_size=excluded.publication_size,withdrawn=excluded.withdrawn`, payload, p.Generated, p.Total)
	if err != nil {
		return err
	}
	return publishReleases(ctx, tx, p)
}

func refresh(parent context.Context, pool *pgxpool.Pool) error {
	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	p, err := fetch(ctx, client)
	if err != nil {
		return err
	}
	if p.Total < 300 || len(p.Records) < 3000 {
		return errors.New("unexpected lifecycle coverage")
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return publish(ctx, tx, p) })
	if err == nil {
		slog.Info("Lifecycle published", "products", p.Total, "releases", len(p.Records), "generated", p.Generated)
	}
	return err
}

// Run performs an immediate refresh and backs off independently of CVE jobs.
func Run(ctx context.Context, pool *pgxpool.Pool) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if err := refresh(ctx, pool); err != nil {
				slog.Warn("Lifecycle refresh deferred", "error", err)
				timer.Reset(time.Hour)
			} else {
				timer.Reset(12 * time.Hour)
			}
		}
	}
}
