CREATE TABLE schema_meta (
    version INTEGER NOT NULL
);

CREATE TABLE http_cache (
    url TEXT PRIMARY KEY,
    etag TEXT,
    body BLOB NOT NULL,
    content_type TEXT,
    stored_at_ms INTEGER NOT NULL,
    fresh_until_ms INTEGER NOT NULL,
    status INTEGER NOT NULL
);

CREATE TABLE source_cooldowns (
    source_key TEXT PRIMARY KEY,
    until_wall_ms INTEGER NOT NULL
);

CREATE TABLE advisories (
    id INTEGER PRIMARY KEY,
    source_system TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    profile TEXT,
    assignment_status TEXT NOT NULL,
    assignment_reason TEXT NOT NULL,
    nvd_last_modified TEXT,
    vendor_url TEXT,
    latest_revision_id INTEGER,
    UNIQUE (source_system, cve_id)
);

CREATE TABLE evidence (
    id INTEGER PRIMARY KEY,
    source_kind TEXT NOT NULL,
    url TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    excerpt TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    http_status INTEGER,
    etag TEXT
);

CREATE INDEX idx_evidence_lookup ON evidence (url, content_hash);

CREATE TABLE revisions (
    id INTEGER PRIMARY KEY,
    advisory_id INTEGER NOT NULL REFERENCES advisories (id),
    revision_no INTEGER NOT NULL,
    predecessor_id INTEGER REFERENCES revisions (id),
    status TEXT NOT NULL,
    facts_json TEXT NOT NULL,
    content_signature TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    nvd_hash TEXT NOT NULL,
    vendor_hash TEXT,
    UNIQUE (advisory_id, revision_no)
);

CREATE INDEX idx_revisions_advisory ON revisions (advisory_id, revision_no);

CREATE TABLE reports (
    id TEXT PRIMARY KEY,
    revision_id INTEGER NOT NULL UNIQUE REFERENCES revisions (id),
    advisory_id INTEGER NOT NULL,
    cve_id TEXT NOT NULL,
    published_at TEXT NOT NULL,
    summary_de TEXT NOT NULL,
    facts_json TEXT NOT NULL,
    change_fields_json TEXT NOT NULL,
    model_id TEXT NOT NULL,
    model_digest TEXT NOT NULL,
    format_version INTEGER NOT NULL,
    evidence_ids_json TEXT NOT NULL,
    predecessor_report_id TEXT
);

CREATE INDEX idx_reports_list ON reports (published_at DESC, id DESC);

CREATE TABLE runs (
    id INTEGER PRIMARY KEY,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    result TEXT NOT NULL,
    nvd_window_start TEXT,
    nvd_window_end TEXT,
    counters_json TEXT NOT NULL,
    error_class TEXT,
    detail TEXT
);

CREATE TABLE nvd_cursor (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_complete_end TEXT,
    coverage_start TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE vendor_checks (
    url TEXT PRIMARY KEY,
    checked_at TEXT,
    http_status INTEGER,
    error_class TEXT,
    etag TEXT
);

CREATE TABLE catalog_observations (
    id INTEGER PRIMARY KEY,
    observed_at TEXT NOT NULL,
    slug TEXT NOT NULL,
    provider_name TEXT,
    api_base TEXT,
    deviation TEXT,
    raw_json TEXT NOT NULL
);

CREATE TABLE model_calls (
    id INTEGER PRIMARY KEY,
    revision_id INTEGER,
    cve_id TEXT,
    called_at TEXT NOT NULL,
    calls INTEGER NOT NULL,
    outcome TEXT NOT NULL
);
