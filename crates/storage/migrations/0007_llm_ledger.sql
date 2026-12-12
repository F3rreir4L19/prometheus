-- Model call ledger (ADR 0008, M4a). A call is reserved before the provider is contacted and
-- finished exactly once. Finished calls and cache hits are immutable.
ALTER TABLE llm_calls ADD COLUMN candidate_id TEXT;
ALTER TABLE llm_calls ADD COLUMN day INTEGER CHECK (day IS NULL OR day >= 0);
ALTER TABLE llm_calls ADD COLUMN reserved_tokens INTEGER CHECK (reserved_tokens IS NULL OR reserved_tokens >= 0);
ALTER TABLE llm_calls ADD COLUMN reserved_cost_microunits INTEGER
    CHECK (reserved_cost_microunits IS NULL OR reserved_cost_microunits >= 0);
ALTER TABLE llm_calls ADD COLUMN finished_at INTEGER;
ALTER TABLE llm_calls ADD COLUMN outcome TEXT;
ALTER TABLE llm_calls ADD COLUMN result_json TEXT CHECK (result_json IS NULL OR json_valid(result_json));

CREATE INDEX llm_calls_by_program_day ON llm_calls (program_id, day);

CREATE TRIGGER llm_calls_known_status BEFORE INSERT ON llm_calls
WHEN NEW.status NOT IN ('reserved', 'cache_hit')
BEGIN SELECT RAISE(ABORT, 'a model call starts reserved or as a cache hit'); END;

CREATE TRIGGER llm_calls_finish_once BEFORE UPDATE ON llm_calls
WHEN OLD.status <> 'reserved'
    OR NEW.status NOT IN ('completed', 'rejected', 'failed')
    OR NEW.id IS NOT OLD.id OR NEW.program_id IS NOT OLD.program_id
    OR NEW.cache_key IS NOT OLD.cache_key OR NEW.candidate_id IS NOT OLD.candidate_id
    OR NEW.created_at IS NOT OLD.created_at OR NEW.currency IS NOT OLD.currency
    OR NEW.day IS NOT OLD.day OR NEW.reserved_tokens IS NOT OLD.reserved_tokens
    OR NEW.reserved_cost_microunits IS NOT OLD.reserved_cost_microunits
    OR NEW.input_tokens IS NULL OR NEW.output_tokens IS NULL OR NEW.cost_microunits IS NULL
    OR (NEW.status = 'completed') <> (NEW.result_json IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'a reserved model call is finished exactly once'); END;

CREATE TRIGGER llm_calls_no_delete BEFORE DELETE ON llm_calls
BEGIN SELECT RAISE(ABORT, 'the model call ledger is append-only'); END;
