-- +goose Up
SET LOCAL lock_timeout='2s';
CREATE TABLE public.software_releases (
 product text NOT NULL REFERENCES public.software_lifecycles(product),
 branch text NOT NULL CHECK(length(branch) BETWEEN 1 AND 160),
 version text NOT NULL CHECK(length(version) BETWEEN 1 AND 160),
 released_at date,
 release_url text,
 source text NOT NULL DEFAULT 'endoflife.date',
 first_seen_at timestamptz NOT NULL DEFAULT now(),
 last_seen_at timestamptz NOT NULL DEFAULT now(),
 generated_at timestamptz NOT NULL,
 superseded_at timestamptz,
 withdrawn_at timestamptz,
 publication_size integer NOT NULL CHECK(publication_size > 0),
 metadata jsonb NOT NULL,
 PRIMARY KEY (product, branch, version, source)
);
-- Scope readers inherit pg_read_all_data. Owner publication and the
-- separately installed owner-backed console view are the only access paths.
ALTER TABLE public.software_releases ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.software_releases FROM PUBLIC;
-- +goose StatementBegin
DO $acl$ BEGIN
 IF to_regrole('reader') IS NOT NULL THEN
  REVOKE ALL ON public.software_releases FROM reader;
 END IF;
 IF to_regrole('twa-app') IS NOT NULL THEN
  REVOKE ALL ON public.software_releases FROM "twa-app";
 END IF;
END $acl$;
-- +goose StatementEnd
CREATE UNIQUE INDEX software_releases_current ON public.software_releases(product,branch,source)
 WHERE withdrawn_at IS NULL AND superseded_at IS NULL;
CREATE INDEX software_releases_observed ON public.software_releases(last_seen_at DESC);
-- +goose Down
-- Remove the dependent API view first and preserve historical observations.
DROP TABLE public.software_releases;
