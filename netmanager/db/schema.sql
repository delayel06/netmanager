-- NetManager SQLite Rollup Schema (WAL mode)
-- Stores ONLY aggregated rollups, key-name schemas, masked alert evidence, and baselines.
-- Raw packets and raw request/response bodies are never persisted.

CREATE TABLE IF NOT EXISTS apps (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    exe_path        TEXT NOT NULL UNIQUE,
    exe_name        TEXT NOT NULL,
    parent_exe_name TEXT NOT NULL DEFAULT '',
    sample_cmdline  TEXT NOT NULL DEFAULT '',
    first_seen_at   INTEGER NOT NULL,
    last_seen_at    INTEGER NOT NULL,
    is_trusted_app  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS domains (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    domain          TEXT NOT NULL UNIQUE,
    etld_plus_one   TEXT NOT NULL DEFAULT '',
    is_ip_literal   INTEGER NOT NULL DEFAULT 0,
    first_seen_at   INTEGER NOT NULL,
    last_seen_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS traffic_rollups (
    bucket_start          INTEGER NOT NULL,
    app_id                INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    domain_id             INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    dest_port             INTEGER NOT NULL,
    protocol              TEXT NOT NULL,
    inspection_mode       TEXT NOT NULL,
    conn_count            INTEGER NOT NULL DEFAULT 0,
    bytes_out             INTEGER NOT NULL DEFAULT 0,
    bytes_in              INTEGER NOT NULL DEFAULT 0,
    idle_conn_count       INTEGER NOT NULL DEFAULT 0,
    idle_bytes_out        INTEGER NOT NULL DEFAULT 0,
    categories_json       TEXT NOT NULL DEFAULT '{}',
    schema_keys_json      TEXT NOT NULL DEFAULT '[]',
    sensitive_tags_json   TEXT NOT NULL DEFAULT '{}',
    sample_endpoints_json TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (bucket_start, app_id, domain_id, dest_port, protocol, inspection_mode)
);

CREATE TABLE IF NOT EXISTS app_domain_baselines (
    app_id          INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    domain_id       INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    first_seen_at   INTEGER NOT NULL,
    last_seen_at    INTEGER NOT NULL,
    total_bytes_out INTEGER NOT NULL DEFAULT 0,
    total_conns     INTEGER NOT NULL DEFAULT 0,
    trust_status    TEXT NOT NULL DEFAULT 'unreviewed',
    notes           TEXT NOT NULL DEFAULT '',
    updated_at      INTEGER NOT NULL,
    PRIMARY KEY (app_id, domain_id)
);

CREATE TABLE IF NOT EXISTS alerts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at      INTEGER NOT NULL,
    severity        TEXT NOT NULL,
    alert_type      TEXT NOT NULL,
    app_id          INTEGER REFERENCES apps(id) ON DELETE CASCADE,
    domain_id       INTEGER REFERENCES domains(id) ON DELETE CASCADE,
    bucket_start    INTEGER NOT NULL,
    title           TEXT NOT NULL,
    summary         TEXT NOT NULL,
    details_json    TEXT NOT NULL DEFAULT '{}',
    acknowledged    INTEGER NOT NULL DEFAULT 0,
    dedup_key       TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS settings (
    key             TEXT PRIMARY KEY,
    value_json      TEXT NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rollups_bucket ON traffic_rollups(bucket_start);
CREATE INDEX IF NOT EXISTS idx_rollups_app_bucket ON traffic_rollups(app_id, bucket_start);
CREATE INDEX IF NOT EXISTS idx_rollups_domain_bucket ON traffic_rollups(domain_id, bucket_start);
CREATE INDEX IF NOT EXISTS idx_alerts_ack_time ON alerts(acknowledged, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_baselines_trust ON app_domain_baselines(trust_status);
