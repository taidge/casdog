DROP TRIGGER users_wake_writable_syncers ON users;
DROP FUNCTION wake_writable_syncers();

CREATE FUNCTION wake_writable_syncers() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE tenants text[];
BEGIN
    IF TG_OP = 'INSERT' THEN
        SELECT array_agg(DISTINCT owner) INTO tenants FROM inserted;
    ELSE
        SELECT array_agg(DISTINCT tenant) INTO tenants
        FROM inserted n FULL JOIN previous p USING (id)
        CROSS JOIN LATERAL unnest(ARRAY[n.owner,p.owner]) AS names(tenant)
        WHERE ROW(n.owner,n.name,n.display_name,n.first_name,n.last_name,n.email,n.email_verified,n.phone,n.avatar,n.affiliation,n.external_id,n.ldap,n.signup_application,n.password_hash,n.password_type,n.password_salt,n.is_forbidden,n.is_deleted,n.is_admin,n.score)
            IS DISTINCT FROM ROW(p.owner,p.name,p.display_name,p.first_name,p.last_name,p.email,p.email_verified,p.phone,p.avatar,p.affiliation,p.external_id,p.ldap,p.signup_application,p.password_hash,p.password_type,p.password_salt,p.is_forbidden,p.is_deleted,p.is_admin,p.score);
    END IF;
    UPDATE syncer_runtime_state r
       SET next_run_at = LEAST(r.next_run_at,clock_timestamp()),
           change_generation = r.change_generation + 1
      FROM syncers s
     WHERE s.id=r.syncer_id AND s.is_enabled AND NOT s.is_read_only
       AND s.organization = ANY(tenants);
    RETURN NULL;
END $$;
CREATE TRIGGER users_wake_insert AFTER INSERT ON users
    REFERENCING NEW TABLE AS inserted
    FOR EACH STATEMENT EXECUTE FUNCTION wake_writable_syncers();
CREATE TRIGGER users_wake_update AFTER UPDATE ON users
    REFERENCING OLD TABLE AS previous NEW TABLE AS inserted
    FOR EACH STATEMENT EXECUTE FUNCTION wake_writable_syncers();
