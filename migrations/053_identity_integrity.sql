CREATE TABLE seed_versions (
    version integer PRIMARY KEY,
    completed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- A code identifies exactly one invitation inside a tenant. Application is
-- an eligibility condition, never a fallback to a different invitation.
ALTER TABLE invitations ADD CONSTRAINT exact_invitation
    CHECK (NOT is_regexp AND btrim(code) <> '' AND quota >= -1 AND used_count >= 0);
CREATE UNIQUE INDEX invitation_tenant_code ON invitations(owner, btrim(code));

ALTER TABLE users ADD COLUMN profile_version bigint NOT NULL DEFAULT 0;

-- Static policy data belongs to the database version.

INSERT INTO permissions (
    id, owner, name, display_name, description,
    resource_type, resources, actions, effect,
    is_enabled,
    created_at, updated_at
) VALUES (
    gen_random_uuid()::text, 'built-in', 'permission-built-in', 'Built-in Permission', 'Built-in Permission',
    'Application', 'app-built-in', 'Read,Write,Admin', 'Allow',
    true,
    NOW(), NOW()
)
ON CONFLICT (owner, name) DO NOTHING;

INSERT INTO casbin_models (
    id, owner, name, display_name, description,
    model_text, is_enabled,
    created_at, updated_at
) VALUES (
    gen_random_uuid()::text, 'built-in', 'api-model-built-in', 'API Model', 'Built-in API authorization model',
    $model$[request_definition]
r = subOwner, subName, method, urlPath, objOwner, objName

[policy_definition]
p = subOwner, subName, method, urlPath, objOwner, objName

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = (r.subOwner == p.subOwner || p.subOwner == "*") && \
    (r.subName == p.subName || p.subName == "*" || r.subName != "anonymous" && p.subName == "!anonymous") && \
    (r.method == p.method || p.method == "*") && \
    (keyMatch2(r.urlPath, p.urlPath) || p.urlPath == "*") && \
    (r.objOwner == p.objOwner || p.objOwner == "*") && \
    (r.objName == p.objName || p.objName == "*") || \
    (r.subOwner == r.objOwner && r.subName == r.objName)$model$, true,
    NOW(), NOW()
)
ON CONFLICT (owner, name) DO NOTHING;

INSERT INTO casbin_models (
    id, owner, name, display_name, description,
    model_text, is_enabled,
    created_at, updated_at
) VALUES (
    gen_random_uuid()::text, 'built-in', 'user-model-built-in', 'Built-in Model', 'Built-in user authorization model',
    $model$[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act$model$, true,
    NOW(), NOW()
)
ON CONFLICT (owner, name) DO NOTHING;

INSERT INTO casbin_adapters (
    id, owner, name, display_name, description,
    adapter_type, is_enabled,
    created_at, updated_at
) VALUES (
    gen_random_uuid()::text, 'built-in', 'api-adapter-built-in', 'API Adapter', 'Built-in API adapter (casbin_api_rule table)',
    'database', true,
    NOW(), NOW()
)
ON CONFLICT (owner, name) DO NOTHING;

INSERT INTO casbin_adapters (
    id, owner, name, display_name, description,
    adapter_type, is_enabled,
    created_at, updated_at
) VALUES (
    gen_random_uuid()::text, 'built-in', 'user-adapter-built-in', 'User Adapter', 'Built-in user adapter (casbin_user_rule table)',
    'database', true,
    NOW(), NOW()
)
ON CONFLICT (owner, name) DO NOTHING;

INSERT INTO casbin_enforcers (
    id, owner, name, display_name, description,
    model_id, adapter_id, is_enabled,
    created_at, updated_at
) VALUES (
    gen_random_uuid()::text, 'built-in', 'api-enforcer-built-in', 'API Enforcer', 'Built-in API enforcer',
    (SELECT id FROM casbin_models WHERE owner = 'built-in' AND name = 'api-model-built-in'), (SELECT id FROM casbin_adapters WHERE owner = 'built-in' AND name = 'api-adapter-built-in'), true,
    NOW(), NOW()
)
ON CONFLICT (owner, name) DO NOTHING;

INSERT INTO casbin_enforcers (
    id, owner, name, display_name, description,
    model_id, adapter_id, is_enabled,
    created_at, updated_at
) VALUES (
    gen_random_uuid()::text, 'built-in', 'user-enforcer-built-in', 'User Enforcer', 'Built-in user enforcer',
    (SELECT id FROM casbin_models WHERE owner = 'built-in' AND name = 'user-model-built-in'), (SELECT id FROM casbin_adapters WHERE owner = 'built-in' AND name = 'user-adapter-built-in'), true,
    NOW(), NOW()
)
ON CONFLICT (owner, name) DO NOTHING;

INSERT INTO providers (
        id, owner, name, display_name, category, type,
        created_at, updated_at
    ) VALUES (
        gen_random_uuid()::text, 'admin', 'provider_captcha_default', 'Captcha Default', 'Captcha', 'Default',
        NOW(), NOW()
    )
    ON CONFLICT (owner, name) DO NOTHING;

INSERT INTO providers (
        id, owner, name, display_name, category, type,
        created_at, updated_at
    ) VALUES (
        gen_random_uuid()::text, 'admin', 'provider_balance', 'Balance', 'Payment', 'Balance',
        NOW(), NOW()
    )
    ON CONFLICT (owner, name) DO NOTHING;

INSERT INTO providers (
        id, owner, name, display_name, category, type,
        created_at, updated_at
    ) VALUES (
        gen_random_uuid()::text, 'admin', 'provider_payment_dummy', 'Dummy Payment', 'Payment', 'Dummy',
        NOW(), NOW()
    )
    ON CONFLICT (owner, name) DO NOTHING;

UPDATE operation_settings SET data = (data - 'dbMaxIdleConns') || '{"dbIdleSeconds":0}'::jsonb WHERE singleton;
