-- One bounded, resumable cloud snapshot per Syncer. Authentication tokens,
-- assertions and source credentials never belong in these tables.
CREATE TABLE syncer_cloud_runs (
    syncer_id VARCHAR(36) PRIMARY KEY REFERENCES syncers(id) ON DELETE CASCADE,
    run_id VARCHAR(36) NOT NULL UNIQUE,
    configuration_stamp VARCHAR(64) NOT NULL,
    approval_generation VARCHAR(36),
    worker_token VARCHAR(36) NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('collecting','ready','applied','failed')),
    phase TEXT NOT NULL DEFAULT 'authentication',
    pages INTEGER NOT NULL DEFAULT 0 CHECK(pages BETWEEN 0 AND 4096),
    requests INTEGER NOT NULL DEFAULT 0 CHECK(requests BETWEEN 0 AND 4096),
    bytes BIGINT NOT NULL DEFAULT 0 CHECK(bytes BETWEEN 0 AND 67108864),
    resumes INTEGER NOT NULL DEFAULT 0 CHECK(resumes>=0),
    started_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()+INTERVAL '24 hours',
    error TEXT
);
CREATE INDEX syncer_cloud_expiry ON syncer_cloud_runs(expires_at);
CREATE TABLE syncer_cloud_pages (
    run_id VARCHAR(36) NOT NULL REFERENCES syncer_cloud_runs(run_id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL CHECK(sequence BETWEEN 0 AND 4095),
    request_hash VARCHAR(64) NOT NULL,
    payload JSONB NOT NULL CHECK(jsonb_typeof(payload)='object'),
    PRIMARY KEY(run_id,sequence)
);
