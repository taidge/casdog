-- Only server-generated object keys enter this table. A metadata-only
-- resource, including any pre-migration row of unknown provenance, never
-- grants permission to delete anything at a storage provider.
CREATE TABLE managed_objects(
    id text PRIMARY KEY,
    owner text NOT NULL,
    provider_id text,
    destination text NOT NULL,
    object_key text NOT NULL,
    operator_scope boolean NOT NULL,
    state text NOT NULL CHECK(state IN ('uploading','live','deleting')),
    next_attempt_at timestamptz,
    attempts integer NOT NULL DEFAULT 0,
    last_error text,
    UNIQUE(owner,destination,object_key)
);
CREATE INDEX cleanup_due ON managed_objects(next_attempt_at) WHERE next_attempt_at IS NOT NULL;
CREATE FUNCTION enqueue_resource_cleanup() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- Publication already tied this resource ID to the reserved key. Use
    -- that immutable key even if the resource name or URL has changed.
    UPDATE managed_objects SET state='deleting', next_attempt_at=now()
        WHERE id=OLD.id AND owner=OLD.owner AND state='live';
    RETURN NULL;
END $$;
CREATE TRIGGER resource_cleanup AFTER DELETE ON resources
    FOR EACH ROW EXECUTE FUNCTION enqueue_resource_cleanup();
