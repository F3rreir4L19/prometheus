-- Daily write outcome counters for the ADR 0002 contention criterion.
CREATE TABLE write_outcomes (
    day INTEGER NOT NULL CHECK (day >= 0),
    operation TEXT NOT NULL CHECK (length(operation) BETWEEN 1 AND 64),
    committed INTEGER NOT NULL DEFAULT 0 CHECK (committed >= 0),
    busy INTEGER NOT NULL DEFAULT 0 CHECK (busy >= 0),
    failed INTEGER NOT NULL DEFAULT 0 CHECK (failed >= 0),
    PRIMARY KEY (day, operation)
);

CREATE TRIGGER write_outcomes_only_increase BEFORE UPDATE ON write_outcomes
WHEN NEW.day IS NOT OLD.day OR NEW.operation IS NOT OLD.operation
  OR NEW.committed < OLD.committed OR NEW.busy < OLD.busy OR NEW.failed < OLD.failed
BEGIN SELECT RAISE(ABORT, 'write outcome counters only increase'); END;

CREATE TRIGGER write_outcomes_no_delete BEFORE DELETE ON write_outcomes
BEGIN SELECT RAISE(ABORT, 'write outcome counters are kept'); END;
