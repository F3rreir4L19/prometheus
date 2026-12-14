-- Platform-native snapshots keep where the reviewed document came from.
ALTER TABLE scope_snapshots ADD COLUMN platform_origin TEXT;
ALTER TABLE scope_snapshots ADD COLUMN platform_payload_blake3 TEXT
    CHECK (platform_payload_blake3 IS NULL OR length(platform_payload_blake3) = 64);

CREATE TRIGGER platform_snapshots_require_provenance BEFORE INSERT ON scope_snapshots
WHEN (NEW.source = 'platform_native') <> (
    NEW.platform_origin IS NOT NULL AND NEW.platform_payload_blake3 IS NOT NULL
)
BEGIN
    SELECT RAISE(ABORT, 'platform provenance must match the snapshot source');
END;
