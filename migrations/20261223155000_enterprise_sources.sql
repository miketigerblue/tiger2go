-- +goose Up
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '12s';
ALTER TABLE public.release_collection_state
 DROP CONSTRAINT release_collection_state_source_check,
 ADD CONSTRAINT release_collection_state_source_check
 CHECK (source IN ('npm','pypi','nodejs','dotnet','maven','nuget','github','vendor'));

-- +goose Down
-- Deliberately refuse downgrade after publication. Roll back producers first
-- and preserve their history and the expanded constraint on deployed systems.
SET LOCAL lock_timeout = '2s';
ALTER TABLE public.release_collection_state
 DROP CONSTRAINT release_collection_state_source_check,
 ADD CONSTRAINT release_collection_state_source_check
 CHECK (source IN ('npm','pypi','nodejs','dotnet'));
