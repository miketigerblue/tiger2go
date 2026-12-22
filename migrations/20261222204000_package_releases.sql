-- +goose Up
SET LOCAL lock_timeout='2s';
CREATE TABLE public.release_collection_state (
 source text NOT NULL CHECK (source IN ('npm','pypi','nodejs','dotnet')),
 target text NOT NULL CHECK (length(target) BETWEEN 1 AND 214),
 enabled boolean NOT NULL DEFAULT true,
 priority boolean NOT NULL,
 checked_at timestamptz,
 changed_at timestamptz,
 attempted_at timestamptz,
 next_at timestamptz NOT NULL DEFAULT now(),
 failures integer NOT NULL DEFAULT 0,
 issue text,
 etag text,
 size integer NOT NULL DEFAULT 0 CHECK(size BETWEEN 0 AND 5000),
 PRIMARY KEY(source,target)
);
CREATE INDEX release_collection_due ON public.release_collection_state(next_at) WHERE enabled;
CREATE TABLE public.package_releases (
 source text NOT NULL,
 target text NOT NULL,
 package_name text NOT NULL,
 version text NOT NULL CHECK(length(version) BETWEEN 1 AND 120),
 purl text,
 published_at timestamptz,
 source_url text NOT NULL,
 prerelease boolean NOT NULL,
 deprecated boolean NOT NULL,
 withdrawn boolean NOT NULL,
 metadata jsonb NOT NULL,
 first_seen_at timestamptz NOT NULL DEFAULT now(),
 last_seen_at timestamptz NOT NULL DEFAULT now(),
 missing_at timestamptz,
 PRIMARY KEY(source,target,package_name,version),
 FOREIGN KEY(source,target) REFERENCES public.release_collection_state(source,target)
);
CREATE INDEX package_releases_visible ON public.package_releases(source,target,published_at DESC) WHERE missing_at IS NULL;
ALTER TABLE public.package_releases ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.release_collection_state ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.package_releases, public.release_collection_state FROM PUBLIC;
-- +goose StatementBegin
DO $access$ BEGIN
 IF to_regrole('reader') IS NOT NULL THEN
 REVOKE ALL ON public.package_releases,public.release_collection_state FROM reader;
 END IF;
 IF to_regrole('twa-app') IS NOT NULL THEN
 REVOKE ALL ON public.package_releases,public.release_collection_state FROM "twa-app";
 END IF;
END $access$;
-- +goose StatementEnd

-- +goose Down
-- Remove dependent views and archive evidence before a deliberate teardown.
DROP TABLE public.package_releases;
DROP TABLE public.release_collection_state;
