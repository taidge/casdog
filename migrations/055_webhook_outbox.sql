-- Only a database operator can authorize a private destination. Editing
-- the URL invalidates the grant. API DTOs cannot write this column.
ALTER TABLE webhooks ADD COLUMN approved_private_url text;
-- A committed user or paid order produces one immutable event per subscriber.
ALTER TABLE webhook_events ADD COLUMN event_key text,
    ADD COLUMN next_attempt_at timestamptz;
CREATE UNIQUE INDEX webhook_once ON webhook_events(webhook_id,event_key);
CREATE INDEX webhook_due ON webhook_events(next_attempt_at) WHERE next_attempt_at IS NOT NULL;

CREATE FUNCTION publish_business_event() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    topic text := TG_ARGV[0];
    kind text := split_part(topic,'.',1);
    emitted timestamptz := clock_timestamp();
BEGIN
    INSERT INTO webhook_events(id,owner,name,organization,webhook_id,event,event_key,payload,next_attempt_at)
    SELECT gen_random_uuid()::text,w.owner,gen_random_uuid()::text,NEW.owner,w.id,topic,topic||'/'||NEW.id,
           jsonb_build_object('event',topic,'action',TG_ARGV[1],'entity_type',kind,
             'entity_id',NEW.id,'entity_name',NEW.name,'owner',NEW.owner,
             'timestamp',emitted,'data',jsonb_build_object('id',NEW.id,'name',NEW.name)),emitted
      FROM webhooks w WHERE w.is_enabled AND w.organization=NEW.owner
        AND (w.owner=NEW.owner OR w.owner IN ('admin','built-in'))
        AND CASE WHEN w.events IS NULL THEN true
                 WHEN w.events IS JSON ARRAY THEN w.events::jsonb ? topic ELSE false END
    ON CONFLICT (webhook_id,event_key) DO NOTHING;
    RETURN NULL;
END $$;
CREATE TRIGGER user_created_outbox AFTER INSERT ON users
    FOR EACH ROW EXECUTE FUNCTION publish_business_event('user.created','create');
CREATE TRIGGER order_paid_outbox AFTER UPDATE OF state ON orders
    FOR EACH ROW WHEN (lower(NEW.state)='paid' AND lower(OLD.state) IS DISTINCT FROM 'paid')
    EXECUTE FUNCTION publish_business_event('order.paid','pay');
