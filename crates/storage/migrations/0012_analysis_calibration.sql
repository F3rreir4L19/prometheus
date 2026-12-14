-- Analysis calibration (ADR 0015, M7d). The analysis records one disposition per analyzer and
-- candidate before any human verdict exists; the reviewer records one closed verdict per
-- candidate. Comparing the two measures the analysis against people, never the other way round.
CREATE TABLE analysis_dispositions (
    id TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 64),
    program_id TEXT NOT NULL,
    candidate_id TEXT NOT NULL,
    analyzer TEXT NOT NULL CHECK (length(analyzer) BETWEEN 1 AND 64),
    disposition TEXT NOT NULL
        CHECK (disposition IN ('dismiss', 'needs_evidence', 'needs_human_review')),
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    UNIQUE (candidate_id, analyzer),
    FOREIGN KEY (program_id, candidate_id) REFERENCES candidate_findings (program_id, id)
);

CREATE INDEX analysis_dispositions_by_analyzer ON analysis_dispositions (analyzer, candidate_id);

CREATE TABLE human_verdicts (
    candidate_id TEXT PRIMARY KEY NOT NULL,
    program_id TEXT NOT NULL,
    reviewer_id TEXT NOT NULL CHECK (length(reviewer_id) BETWEEN 1 AND 64),
    verdict TEXT NOT NULL CHECK (verdict IN ('valid', 'invalid')),
    decided_at INTEGER NOT NULL CHECK (decided_at >= 0),
    FOREIGN KEY (program_id, candidate_id) REFERENCES candidate_findings (program_id, id)
);

-- A disposition written after the verdict would grade the analysis with the answer in hand.
CREATE TRIGGER dispositions_precede_verdicts BEFORE INSERT ON analysis_dispositions
WHEN EXISTS (SELECT 1 FROM human_verdicts WHERE candidate_id = NEW.candidate_id)
    OR EXISTS (
        SELECT 1 FROM candidate_transitions
        WHERE candidate_id = NEW.candidate_id AND to_state = 'human_validated'
    )
BEGIN SELECT RAISE(ABORT, 'the analysis is recorded before the human verdict'); END;

-- "Valid" means a person already approved the human_validated step for this candidate.
CREATE TRIGGER verdicts_valid_follow_validation BEFORE INSERT ON human_verdicts
WHEN NEW.verdict = 'valid' AND NOT EXISTS (
    SELECT 1 FROM candidate_transitions
    WHERE candidate_id = NEW.candidate_id AND program_id = NEW.program_id
      AND to_state = 'human_validated' AND transitioned_at <= NEW.decided_at
)
BEGIN SELECT RAISE(ABORT, 'a valid verdict needs the approved human validation'); END;

CREATE TRIGGER verdicts_invalid_precede_validation BEFORE INSERT ON human_verdicts
WHEN NEW.verdict = 'invalid' AND EXISTS (
    SELECT 1 FROM candidate_transitions
    WHERE candidate_id = NEW.candidate_id AND to_state = 'human_validated'
)
BEGIN SELECT RAISE(ABORT, 'a validated candidate cannot be judged invalid'); END;

-- An invalid verdict closes the candidate: no later step, human or machine.
CREATE TRIGGER transitions_stop_at_invalid_verdicts BEFORE INSERT ON candidate_transitions
WHEN EXISTS (
    SELECT 1 FROM human_verdicts WHERE candidate_id = NEW.candidate_id AND verdict = 'invalid'
)
BEGIN SELECT RAISE(ABORT, 'the candidate was judged invalid'); END;

CREATE TRIGGER analysis_dispositions_no_update BEFORE UPDATE ON analysis_dispositions
BEGIN SELECT RAISE(ABORT, 'analysis dispositions are append-only'); END;

CREATE TRIGGER analysis_dispositions_no_delete BEFORE DELETE ON analysis_dispositions
BEGIN SELECT RAISE(ABORT, 'analysis dispositions are append-only'); END;

CREATE TRIGGER human_verdicts_no_update BEFORE UPDATE ON human_verdicts
BEGIN SELECT RAISE(ABORT, 'human verdicts are append-only'); END;

CREATE TRIGGER human_verdicts_no_delete BEFORE DELETE ON human_verdicts
BEGIN SELECT RAISE(ABORT, 'human verdicts are append-only'); END;
