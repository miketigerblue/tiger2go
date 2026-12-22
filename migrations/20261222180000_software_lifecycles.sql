-- +goose Up
SET LOCAL lock_timeout = '2s';
-- A complete series and its product identifiers travel together. The fixed
-- source is endoflife.date API v1. No inventory or private identifiers.
CREATE TABLE public.software_lifecycles (
    product text PRIMARY KEY CHECK (product ~ '^[a-z0-9_-]{1,96}$'),
    details jsonb NOT NULL CHECK (jsonb_typeof(details->'releases') = 'array'
                                AND jsonb_array_length(details->'releases') > 0),
    generated_at timestamptz NOT NULL,
    checked_at timestamptz NOT NULL,
    publication_size integer NOT NULL CHECK (publication_size > 0),
    withdrawn boolean NOT NULL
);
CREATE TABLE public.software_lifecycle_history (
    product text NOT NULL,
    observed_at timestamptz NOT NULL,
    generated_at timestamptz NOT NULL,
    withdrawn boolean NOT NULL,
    details jsonb NOT NULL,
    PRIMARY KEY (product, observed_at)
);
REVOKE ALL ON public.software_lifecycles, public.software_lifecycle_history FROM PUBLIC;
-- +goose StatementBegin
DO $acl$
BEGIN
    IF to_regrole('reader') IS NOT NULL THEN
        REVOKE ALL ON public.software_lifecycles, public.software_lifecycle_history FROM reader;
    END IF;
    IF to_regrole('twa-app') IS NOT NULL THEN
        REVOKE ALL ON public.software_lifecycles, public.software_lifecycle_history FROM "twa-app";
    END IF;
    IF to_regrole('schema_admin') IS NOT NULL AND current_user = 'fly-user' THEN
        GRANT SELECT ON public.software_lifecycles TO schema_admin;
    END IF;
END $acl$;
-- +goose StatementEnd

-- +goose Down
-- Remove the dependent console API view first. Archive history before removal.
DROP TABLE public.software_lifecycles;
DROP TABLE public.software_lifecycle_history;
