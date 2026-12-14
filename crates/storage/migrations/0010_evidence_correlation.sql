-- Evidence correlation (ADR 0012, M7a). A candidate finding only moves forward along the triage
-- states, one recorded transition at a time. Evidence always points at a stored observation, and
-- its source is the collector of that observation, so model output never counts as a source.
-- Human states require a consumed approval bound to the exact transition and the current head.

CREATE TABLE candidate_transitions (
    id TEXT PRIMARY KEY NOT NULL,
    program_id TEXT NOT NULL,
    candidate_id TEXT NOT NULL,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    evidence_digest TEXT NOT NULL CHECK (length(evidence_digest) = 64),
    operation_hash TEXT NOT NULL CHECK (length(operation_hash) = 64),
    approval_id TEXT UNIQUE REFERENCES approvals (id),
    transitioned_at INTEGER NOT NULL CHECK (transitioned_at >= 0),
    UNIQUE (candidate_id, from_state, to_state),
    FOREIGN KEY (program_id, candidate_id) REFERENCES candidate_findings (program_id, id)
);


CREATE TRIGGER candidates_start_as_candidate BEFORE INSERT ON candidate_findings
WHEN NEW.state <> 'candidate'
BEGIN SELECT RAISE(ABORT, 'a finding starts as a candidate'); END;

CREATE TRIGGER candidates_no_delete BEFORE DELETE ON candidate_findings
BEGIN SELECT RAISE(ABORT, 'candidate findings are append-only'); END;

CREATE TRIGGER candidates_follow_transitions BEFORE UPDATE ON candidate_findings
WHEN NEW.id IS NOT OLD.id OR NEW.program_id IS NOT OLD.program_id
    OR NEW.asset_id IS NOT OLD.asset_id OR NEW.finding_type IS NOT OLD.finding_type
    OR NEW.novelty_score IS NOT OLD.novelty_score OR NEW.evidence_score IS NOT OLD.evidence_score
    OR NEW.created_at IS NOT OLD.created_at OR NEW.triage_version IS NOT OLD.triage_version
    OR NOT EXISTS (
        SELECT 1 FROM candidate_transitions t
        WHERE t.candidate_id = OLD.id AND t.from_state = OLD.state AND t.to_state = NEW.state
    )
BEGIN SELECT RAISE(ABORT, 'a candidate changes state only through a recorded transition'); END;

CREATE TRIGGER transitions_follow_the_triage_order BEFORE INSERT ON candidate_transitions
WHEN (NEW.from_state, NEW.to_state) NOT IN (
        VALUES ('candidate', 'evidence_complete'),
               ('evidence_complete', 'human_review_required'),
               ('human_review_required', 'approved_for_validation'),
               ('approved_for_validation', 'human_validated'),
               ('human_validated', 'report_ready'),
               ('report_ready', 'human_approved_for_submission'))
    OR NEW.from_state IS NOT (
        SELECT c.state FROM candidate_findings c
        WHERE c.id = NEW.candidate_id AND c.program_id = NEW.program_id
    )
BEGIN SELECT RAISE(ABORT, 'transition does not follow the triage order'); END;

CREATE TRIGGER transitions_need_independent_sources BEFORE INSERT ON candidate_transitions
WHEN NEW.to_state = 'evidence_complete' AND (
        NEW.approval_id IS NOT NULL
        OR (SELECT COUNT(DISTINCT e.provenance) FROM evidences e
            WHERE e.candidate_id = NEW.candidate_id) < 2
    )
BEGIN SELECT RAISE(ABORT, 'complete evidence needs two independent sources'); END;

CREATE TRIGGER transitions_machine_steps_take_no_approval BEFORE INSERT ON candidate_transitions
WHEN NEW.to_state = 'human_review_required' AND NEW.approval_id IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'a machine step takes no approval'); END;

-- The report gate belongs to M7b: until then no candidate reaches report_ready.
CREATE TRIGGER transitions_report_gate BEFORE INSERT ON candidate_transitions
WHEN NEW.to_state = 'report_ready'
BEGIN SELECT RAISE(ABORT, 'report drafts are not available yet'); END;

CREATE TRIGGER transitions_human_steps_need_approval BEFORE INSERT ON candidate_transitions
WHEN NEW.to_state IN ('approved_for_validation', 'human_validated', 'human_approved_for_submission')
    AND NOT EXISTS (
        SELECT 1 FROM approvals a JOIN reviews r
            ON r.id = a.review_id AND r.program_id = a.program_id
        WHERE a.id = NEW.approval_id
            AND a.state = 'consumed'
            AND a.program_id = NEW.program_id
            AND r.candidate_id = NEW.candidate_id
            AND a.operation_hash = NEW.operation_hash
            AND a.consumed_at <= NEW.transitioned_at
            AND a.scope_snapshot_id = (
                SELECT h.scope_snapshot_id FROM program_scope_heads h
                WHERE h.program_id = NEW.program_id
            )
    )
BEGIN SELECT RAISE(ABORT, 'a human step needs a consumed approval for this transition'); END;

CREATE TRIGGER transitions_no_update BEFORE UPDATE ON candidate_transitions
BEGIN SELECT RAISE(ABORT, 'candidate transitions are append-only'); END;
CREATE TRIGGER transitions_no_delete BEFORE DELETE ON candidate_transitions
BEGIN SELECT RAISE(ABORT, 'candidate transitions are append-only'); END;

CREATE TRIGGER evidences_point_at_observations BEFORE INSERT ON evidences
WHEN NEW.provenance IS NOT (
        SELECT o.collector FROM observations o
        WHERE o.id = NEW.observation_id AND o.program_id = NEW.program_id
    )
    OR NEW.reproducibility NOT IN ('deterministic', 'intermittent', 'unreproduced')
    OR length(NEW.redacted_blob_ref) <> 71
    OR substr(NEW.redacted_blob_ref, 1, 7) <> 'blake3:'
    OR substr(NEW.redacted_blob_ref, 8) GLOB '*[^0-9a-f]*'
    OR (SELECT c.state FROM candidate_findings c
        WHERE c.id = NEW.candidate_id AND c.program_id = NEW.program_id)
        NOT IN ('candidate', 'evidence_complete', 'human_review_required',
                'approved_for_validation', 'human_validated')
BEGIN SELECT RAISE(ABORT, 'evidence must cite an observation of an open candidate'); END;

CREATE TRIGGER evidences_no_update BEFORE UPDATE ON evidences
BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
CREATE TRIGGER evidences_no_delete BEFORE DELETE ON evidences
BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
