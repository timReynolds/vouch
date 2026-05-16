create table if not exists audit_log (
    id text primary key,
    served_at timestamptz not null default now(),
    client_identity text not null,
    ecosystem text not null,
    package text not null,
    version text not null,
    request_kind text not null,
    artifact_sha256 text,
    native_digest text,
    policy_decision text not null,
    policy_reason text not null,
    verification jsonb not null,
    cache_outcome text not null,
    status_code integer not null default 0,
    method text not null default '',
    upstream_ms integer not null default 0,
    trace_id text
);

create index if not exists audit_log_served_at_idx on audit_log (served_at desc);
create index if not exists audit_log_package_idx on audit_log (ecosystem, package, version);
create index if not exists audit_log_decision_idx on audit_log (policy_decision, served_at desc);
create index if not exists audit_log_status_code_idx on audit_log (status_code, served_at desc);
create index if not exists audit_log_method_idx on audit_log (method, served_at desc) where method != '';

create table if not exists package_trust_state (
    ecosystem text not null,
    package text not null,
    best_trust_level integer not null,
    best_trust_version text not null,
    best_trust_observed_at timestamptz not null,
    last_seen_version text not null,
    last_seen_at timestamptz not null,
    primary key (ecosystem, package)
);
