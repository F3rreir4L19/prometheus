-- Reversible DOM clusters (ADR 0007, M3c). Clusters and decisions are append-only;
-- a membership only ever gains its removal time. Observations are never touched.
ALTER TABLE dedup_clusters ADD COLUMN leader_observation_id TEXT;

CREATE TABLE dedup_overrides (
    id TEXT PRIMARY KEY NOT NULL,
    program_id TEXT NOT NULL,
    cluster_id TEXT NOT NULL,
    observation_id TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('split')),
    reviewer TEXT NOT NULL CHECK (length(reviewer) BETWEEN 1 AND 64),
    decided_at INTEGER NOT NULL CHECK (decided_at >= 0),
    FOREIGN KEY (program_id, cluster_id) REFERENCES dedup_clusters (program_id, id),
    FOREIGN KEY (program_id, observation_id) REFERENCES observations (program_id, id)
);

CREATE INDEX overrides_by_observation ON dedup_overrides (observation_id, cluster_id);
CREATE INDEX memberships_by_observation ON dedup_memberships (observation_id) WHERE removed_at IS NULL;

CREATE TRIGGER clusters_no_update BEFORE UPDATE ON dedup_clusters
BEGIN SELECT RAISE(ABORT, 'clusters are immutable'); END;
CREATE TRIGGER clusters_no_delete BEFORE DELETE ON dedup_clusters
BEGIN SELECT RAISE(ABORT, 'clusters are immutable'); END;
CREATE TRIGGER overrides_no_update BEFORE UPDATE ON dedup_overrides
BEGIN SELECT RAISE(ABORT, 'cluster decisions are immutable'); END;
CREATE TRIGGER overrides_no_delete BEFORE DELETE ON dedup_overrides
BEGIN SELECT RAISE(ABORT, 'cluster decisions are immutable'); END;
CREATE TRIGGER memberships_no_delete BEFORE DELETE ON dedup_memberships
BEGIN SELECT RAISE(ABORT, 'cluster history is preserved'); END;
CREATE TRIGGER memberships_only_close BEFORE UPDATE ON dedup_memberships
WHEN OLD.removed_at IS NOT NULL OR NEW.removed_at IS NULL
    OR NEW.program_id <> OLD.program_id OR NEW.cluster_id <> OLD.cluster_id
    OR NEW.observation_id <> OLD.observation_id OR NEW.joined_at <> OLD.joined_at
BEGIN SELECT RAISE(ABORT, 'a membership can only be closed once'); END;
