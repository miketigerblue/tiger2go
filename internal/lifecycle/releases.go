package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
)

// Latest is the source's observation for one branch, not a complete registry.
type latest struct {
	Version string  `json:"name"`
	Date    *string `json:"date"`
	Link    string  `json:"link"`
}
type observation struct {
	Product string  `json:"product"`
	Branch  string  `json:"branch"`
	Version string  `json:"version"`
	Date    *string `json:"released_at"`
	URL     *string `json:"release_url"`
}

func (p *publication) project() error {
	for i := range p.Products {
		item := &p.Products[i]
		for j := range item.Releases {
			branch := &item.Releases[j]
			r := branch.Latest
			branch.Latest = nil // Keep the existing lifecycle projection and history stable.
			if r == nil || r.Version == "" {
				continue
			}
			if strings.TrimSpace(r.Version) != r.Version || len(r.Version) > 160 || strings.IndexFunc(r.Version, unicode.IsControl) >= 0 {
				return errors.New("invalid latest release version")
			}
			if r.Date != nil {
				if _, err := time.Parse(time.DateOnly, *r.Date); err != nil {
					return errors.New("invalid latest release date")
				}
			}
			row := observation{Product: item.Name, Branch: branch.Name, Version: r.Version, Date: r.Date}
			u, err := url.Parse(r.Link)
			if err == nil && len(r.Link) <= 2048 && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && (u.Port() == "" || u.Port() == "443") && !strings.ContainsAny(r.Link, " \t\r\n\\") {
				row.URL = &r.Link
			}
			p.Records = append(p.Records, row)
		}
	}
	return nil
}

// Called under the lifecycle publication lock and transaction. A newer tip
// supersedes the previous version. Missing evidence is a distinct state.
func publishReleases(ctx context.Context, tx pgx.Tx, p publication) error {
	var prior int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.software_releases
 WHERE source='endoflife.date' AND superseded_at IS NULL AND withdrawn_at IS NULL`).Scan(&prior); err != nil {
		return err
	}
	if len(p.Records) == 0 || len(p.Records)*10 < prior*9 {
		return errors.New("incomplete release publication")
	}
	data, err := json.Marshal(p.Records)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `WITH incoming AS (
 SELECT * FROM jsonb_to_recordset($1::jsonb) AS r(product text,branch text,version text)
 ), changes AS (
 SELECT s.product,s.branch,i.version IS NULL AS missing
 FROM public.software_releases s LEFT JOIN incoming i USING(product,branch)
 WHERE s.source='endoflife.date' AND s.superseded_at IS NULL AND s.withdrawn_at IS NULL
 AND s.version IS DISTINCT FROM i.version
 )
 UPDATE public.software_releases s SET
 superseded_at=CASE WHEN NOT c.missing THEN now() END,
 withdrawn_at=CASE WHEN c.missing THEN now() END
 FROM changes c WHERE s.product=c.product AND s.branch=c.branch
 AND s.source='endoflife.date' AND s.superseded_at IS NULL AND s.withdrawn_at IS NULL`, data)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO public.software_releases
 (product,branch,version,released_at,release_url,generated_at,publication_size,metadata)
 SELECT product,branch,version,released_at,release_url,$2,$3,
 jsonb_build_object('schema',$4::text,'kind','branch_latest')
 FROM jsonb_to_recordset($1::jsonb) AS r(product text,branch text,version text,released_at date,release_url text)
 ON CONFLICT (product,branch,version,source) DO UPDATE
 SET last_seen_at=now(),generated_at=excluded.generated_at,
 release_url=excluded.release_url,released_at=excluded.released_at,
 publication_size=excluded.publication_size,metadata=excluded.metadata,
 withdrawn_at=NULL,superseded_at=NULL`, data, p.Generated, len(p.Records), p.Schema)
	return err
}
