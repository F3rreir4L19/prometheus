-- Assisted report drafts (ADR 0013, M7b). A draft is a numbered revision of claims, and every claim
-- cites evidence of its own candidate. A draft is written in one transaction and closed by a seal
-- that counts its claims and links, so nothing can be added to it afterwards. Only the newest
-- sealed draft opens report_ready, and a submission approval holds only for the draft it named.
-- Nothing in the system submits a report: the operator does, outside Prometheus.

CREATE TABLE report_headers (
    report_id TEXT PRIMARY KEY NOT NULL REFERENCES report_drafts (id),
    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 200)
);

CREATE TABLE report_claims (
    report_id TEXT NOT NULL REFERENCES report_drafts (id),
    claim_key TEXT NOT NULL,
    position INTEGER NOT NULL CHECK (position >= 0),
    section TEXT NOT NULL CHECK (section IN ('summary', 'steps', 'impact', 'remediation')),
    text TEXT NOT NULL CHECK (length(text) BETWEEN 1 AND 4000),
    PRIMARY KEY (report_id, claim_key),
    UNIQUE (report_id, position)
);

CREATE TABLE report_seals (
    report_id TEXT PRIMARY KEY NOT NULL REFERENCES report_drafts (id),
    claim_count INTEGER NOT NULL CHECK (claim_count >= 1),
    link_count INTEGER NOT NULL CHECK (link_count >= claim_count)
);

-- The draft an operation toward report_ready or submission was planned over.
CREATE TABLE candidate_operation_reports (
    operation_id TEXT PRIMARY KEY NOT NULL REFERENCES candidate_operations (id),
    report_id TEXT NOT NULL REFERENCES report_drafts (id)
);

CREATE TRIGGER drafts_follow_validation BEFORE INSERT ON report_drafts
WHEN (SELECT state FROM candidate_findings WHERE id = NEW.candidate_id)
        NOT IN ('human_validated', 'report_ready')
    OR NEW.revision IS NOT (
        SELECT COALESCE(MAX(revision), 0) + 1 FROM report_drafts
        WHERE candidate_id = NEW.candidate_id
    )
    OR length(NEW.redacted_blob_ref) <> 71
    OR substr(NEW.redacted_blob_ref, 1, 7) <> 'blake3:'
    OR substr(NEW.redacted_blob_ref, 8) GLOB '*[^0-9a-f]*'
BEGIN SELECT RAISE(ABORT, 'a draft follows human validation, one revision at a time'); END;

CREATE TRIGGER report_headers_before_seal BEFORE INSERT ON report_headers
WHEN EXISTS (SELECT 1 FROM report_seals WHERE report_id = NEW.report_id)
BEGIN SELECT RAISE(ABORT, 'a sealed draft cannot change'); END;

CREATE TRIGGER report_claims_before_seal BEFORE INSERT ON report_claims
WHEN EXISTS (SELECT 1 FROM report_seals WHERE report_id = NEW.report_id)
BEGIN SELECT RAISE(ABORT, 'a sealed draft cannot change'); END;

CREATE TRIGGER report_links_cite_claims BEFORE INSERT ON report_evidences
WHEN EXISTS (SELECT 1 FROM report_seals WHERE report_id = NEW.report_id)
    OR NOT EXISTS (
        SELECT 1 FROM report_claims
        WHERE report_id = NEW.report_id AND claim_key = NEW.claim_key
    )
BEGIN SELECT RAISE(ABORT, 'a link cites a claim of an unsealed draft'); END;

CREATE TRIGGER report_seals_count_the_draft BEFORE INSERT ON report_seals
WHEN NOT EXISTS (SELECT 1 FROM report_headers WHERE report_id = NEW.report_id)
    OR NEW.claim_count IS NOT (SELECT COUNT(*) FROM report_claims WHERE report_id = NEW.report_id)
    OR NEW.link_count IS NOT (SELECT COUNT(*) FROM report_evidences WHERE report_id = NEW.report_id)
    OR EXISTS (
        SELECT 1 FROM report_claims c
        WHERE c.report_id = NEW.report_id AND NOT EXISTS (
            SELECT 1 FROM report_evidences l
            WHERE l.report_id = c.report_id AND l.claim_key = c.claim_key
        )
    )
BEGIN SELECT RAISE(ABORT, 'every claim of a sealed draft cites evidence'); END;

CREATE TRIGGER operation_reports_name_the_candidate BEFORE INSERT ON candidate_operation_reports
WHEN NOT EXISTS (
        SELECT 1 FROM candidate_operations o JOIN report_drafts d ON d.candidate_id = o.candidate_id
        WHERE o.id = NEW.operation_id AND d.id = NEW.report_id
            AND o.to_state IN ('report_ready', 'human_approved_for_submission')
    )
BEGIN SELECT RAISE(ABORT, 'an operation names a draft of its own candidate'); END;

-- Replaces the M7a placeholder: report steps need the newest draft, sealed, and an operation
-- planned over it.
DROP TRIGGER transitions_report_gate;

CREATE TRIGGER transitions_report_gate BEFORE INSERT ON candidate_transitions
WHEN NEW.to_state IN ('report_ready', 'human_approved_for_submission') AND NOT EXISTS (
        SELECT 1 FROM candidate_operation_reports r
        JOIN report_drafts d ON d.id = r.report_id
        JOIN report_seals s ON s.report_id = d.id
        WHERE r.operation_id = NEW.operation_hash
            AND d.candidate_id = NEW.candidate_id
            AND d.revision = (
                SELECT MAX(revision) FROM report_drafts WHERE candidate_id = NEW.candidate_id
            )
    )
BEGIN SELECT RAISE(ABORT, 'report steps need the newest sealed draft'); END;

CREATE TRIGGER report_drafts_no_update BEFORE UPDATE ON report_drafts
BEGIN SELECT RAISE(ABORT, 'report drafts are append-only'); END;
CREATE TRIGGER report_drafts_no_delete BEFORE DELETE ON report_drafts
BEGIN SELECT RAISE(ABORT, 'report drafts are append-only'); END;
CREATE TRIGGER report_headers_no_update BEFORE UPDATE ON report_headers
BEGIN SELECT RAISE(ABORT, 'report drafts are append-only'); END;
CREATE TRIGGER report_headers_no_delete BEFORE DELETE ON report_headers
BEGIN SELECT RAISE(ABORT, 'report drafts are append-only'); END;
CREATE TRIGGER report_claims_no_update BEFORE UPDATE ON report_claims
BEGIN SELECT RAISE(ABORT, 'report drafts are append-only'); END;
CREATE TRIGGER report_claims_no_delete BEFORE DELETE ON report_claims
BEGIN SELECT RAISE(ABORT, 'report drafts are append-only'); END;
CREATE TRIGGER report_links_no_update BEFORE UPDATE ON report_evidences
BEGIN SELECT RAISE(ABORT, 'report drafts are append-only'); END;
CREATE TRIGGER report_links_no_delete BEFORE DELETE ON report_evidences
BEGIN SELECT RAISE(ABORT, 'report drafts are append-only'); END;
CREATE TRIGGER report_seals_no_update BEFORE UPDATE ON report_seals
BEGIN SELECT RAISE(ABORT, 'report drafts are append-only'); END;
CREATE TRIGGER report_seals_no_delete BEFORE DELETE ON report_seals
BEGIN SELECT RAISE(ABORT, 'report drafts are append-only'); END;
CREATE TRIGGER operation_reports_no_update BEFORE UPDATE ON candidate_operation_reports
BEGIN SELECT RAISE(ABORT, 'candidate operations are append-only'); END;
CREATE TRIGGER operation_reports_no_delete BEFORE DELETE ON candidate_operation_reports
BEGIN SELECT RAISE(ABORT, 'candidate operations are append-only'); END;
