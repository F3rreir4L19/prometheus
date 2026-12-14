-- Offline web inventory (ADR 0007, M3b). Imports are partial: presence and content only.
CREATE TABLE web_runs (
    id TEXT PRIMARY KEY NOT NULL REFERENCES tool_runs (id),
    program_id TEXT NOT NULL,
    scope_snapshot_id TEXT NOT NULL,
    collector TEXT NOT NULL CHECK (collector IN ('katana_import', 'har_import')),
    observed_at INTEGER NOT NULL CHECK (observed_at >= 0),
    input_hash TEXT NOT NULL CHECK (length(input_hash) = 64),
    audit_json TEXT NOT NULL CHECK (json_valid(audit_json)),
    deltas_json TEXT NOT NULL CHECK (json_valid(deltas_json) AND json_type(deltas_json) = 'array'),
    UNIQUE (program_id, collector, observed_at),
    FOREIGN KEY (program_id, scope_snapshot_id) REFERENCES scope_snapshots (program_id, id)
);

CREATE INDEX endpoints_by_shape ON endpoints (route_shape);

CREATE TRIGGER web_observations_require_tool_run BEFORE INSERT ON observations
WHEN NEW.collector IN ('katana_import', 'har_import') AND NOT EXISTS (
    SELECT 1 FROM tool_runs t
    JOIN jobs j ON j.id = t.job_id AND j.scope_snapshot_id = t.scope_snapshot_id
    JOIN program_scope_heads h ON h.scope_snapshot_id = t.scope_snapshot_id
    JOIN scope_snapshots s ON s.id = h.scope_snapshot_id
    WHERE t.id = NEW.tool_run_id AND t.tool = NEW.collector
      AND j.action = CASE NEW.collector WHEN 'katana_import' THEN 'crawl' ELSE 'http' END
      AND h.program_id = NEW.program_id AND t.scope_snapshot_id = NEW.scope_snapshot_id
      AND s.valid_from <= NEW.observed_at AND NEW.observed_at < s.expires_at
      AND NEW.observed_at <= t.started_at
      AND NEW.status = 'present' AND length(NEW.exact_hash) = 64
)
BEGIN SELECT RAISE(ABORT, 'web observation requires a scoped tool run and hash'); END;

CREATE TRIGGER web_runs_require_tool_run BEFORE INSERT ON web_runs
WHEN NOT EXISTS (
    SELECT 1 FROM tool_runs t
    JOIN jobs j ON j.id = t.job_id AND j.scope_snapshot_id = t.scope_snapshot_id
    JOIN program_scope_heads h ON h.scope_snapshot_id = t.scope_snapshot_id
    JOIN scope_snapshots s ON s.id = h.scope_snapshot_id
    WHERE t.id = NEW.id AND t.tool = NEW.collector
      AND j.action = CASE NEW.collector WHEN 'katana_import' THEN 'crawl' ELSE 'http' END
      AND h.program_id = NEW.program_id AND t.scope_snapshot_id = NEW.scope_snapshot_id
      AND s.valid_from <= NEW.observed_at AND NEW.observed_at < s.expires_at
      AND NEW.observed_at <= t.started_at
)
BEGIN SELECT RAISE(ABORT, 'web run requires a scoped tool run'); END;

CREATE TRIGGER web_runs_no_update BEFORE UPDATE ON web_runs
BEGIN SELECT RAISE(ABORT, 'web runs are immutable'); END;
CREATE TRIGGER web_runs_no_delete BEFORE DELETE ON web_runs
BEGIN SELECT RAISE(ABORT, 'web runs are immutable'); END;
CREATE TRIGGER web_tool_runs_no_update BEFORE UPDATE ON tool_runs
WHEN OLD.tool IN ('katana_import', 'har_import') OR NEW.tool IN ('katana_import', 'har_import')
BEGIN SELECT RAISE(ABORT, 'web import tool runs are immutable'); END;
CREATE TRIGGER web_tool_runs_no_delete BEFORE DELETE ON tool_runs
WHEN OLD.tool IN ('katana_import', 'har_import')
BEGIN SELECT RAISE(ABORT, 'web import tool runs are immutable'); END;
