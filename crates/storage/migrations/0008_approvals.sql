-- Review approvals (ADR 0009, M5a). An approval is consumed at most once, by an allowed reviewer
-- in the allowed chat, before it expires and while its scope revision is the published head.
ALTER TABLE approvals ADD COLUMN consumed_by TEXT;
ALTER TABLE approvals ADD COLUMN consumed_chat_id INTEGER;

CREATE TABLE approval_attempts (
    id TEXT PRIMARY KEY NOT NULL,
    approval_id TEXT NOT NULL,
    attempted_at INTEGER NOT NULL CHECK (attempted_at >= 0),
    outcome TEXT NOT NULL,
    reviewer_id TEXT NOT NULL,
    chat_id INTEGER NOT NULL
);

CREATE INDEX approval_attempts_by_approval ON approval_attempts (approval_id, attempted_at);

CREATE TRIGGER approvals_start_pending BEFORE INSERT ON approvals
WHEN NEW.state <> 'pending' OR NEW.consumed_at IS NOT NULL OR NEW.consumed_by IS NOT NULL
    OR NEW.consumed_chat_id IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'an approval starts pending'); END;

CREATE TRIGGER approvals_leave_pending_once BEFORE UPDATE ON approvals
WHEN OLD.state <> 'pending'
    OR NEW.state NOT IN ('consumed', 'expired', 'rejected')
    OR NEW.id IS NOT OLD.id OR NEW.program_id IS NOT OLD.program_id
    OR NEW.review_id IS NOT OLD.review_id OR NEW.scope_snapshot_id IS NOT OLD.scope_snapshot_id
    OR NEW.operation_hash IS NOT OLD.operation_hash OR NEW.nonce IS NOT OLD.nonce
    OR NEW.issued_at IS NOT OLD.issued_at OR NEW.expires_at IS NOT OLD.expires_at
    OR (NEW.state = 'consumed') <> (NEW.consumed_by IS NOT NULL AND NEW.consumed_chat_id IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'an approval leaves pending exactly once'); END;

CREATE TRIGGER approvals_no_delete BEFORE DELETE ON approvals
BEGIN SELECT RAISE(ABORT, 'approvals are append-only'); END;
CREATE TRIGGER approval_attempts_no_update BEFORE UPDATE ON approval_attempts
BEGIN SELECT RAISE(ABORT, 'approval attempts are append-only'); END;
CREATE TRIGGER approval_attempts_no_delete BEFORE DELETE ON approval_attempts
BEGIN SELECT RAISE(ABORT, 'approval attempts are append-only'); END;
