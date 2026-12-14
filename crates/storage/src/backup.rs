//! Online backup, verified restore and restore drills for the local SQLite database.
//!
//! A backup is a `VACUUM INTO` snapshot plus a manifest with the file digest, the applied
//! migrations, a schema digest and an order-independent digest of every table. A restore copies
//! the file while hashing it, checks it against the manifest and only then moves it into place.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};

use futures_util::TryStreamExt;
use serde::{Deserialize, Serialize};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteConnection},
    Connection, Row, SqlitePool,
};

use crate::{StorageError, MIGRATOR};

pub const BACKUP_FORMAT: &str = "prometheus-backup/1";
const MANIFEST_SUFFIX: &str = ".manifest.json";
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const SIDECARS: [&str; 3] = ["-wal", "-shm", "-journal"];

/// Why a backup or restored copy cannot be trusted.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupFault {
    /// The manifest is malformed, oversized or of another format.
    Manifest,
    /// The file bytes differ from the manifest digest or size.
    FileDigest,
    Integrity,
    ForeignKeys,
    /// Applied migrations are not a prefix of the migrations this binary embeds.
    Migrations,
    /// Schema objects, triggers included, differ from the manifest.
    Schema,
    /// Table contents differ from the manifest.
    Tables,
    /// A row of an append-only table in the backup is missing from the live database.
    History,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationEntry {
    pub version: i64,
    pub checksum: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TableDigest {
    pub name: String,
    pub rows: u64,
    pub blake3: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BackupManifest {
    pub format: String,
    /// Read right before the snapshot: the recovery point.
    pub created_at: u64,
    pub file_bytes: u64,
    pub file_blake3: String,
    pub schema_blake3: String,
    pub migrations: Vec<MigrationEntry>,
    pub tables: Vec<TableDigest>,
}

impl BackupManifest {
    pub fn rows(&self) -> u64 {
        self.tables.iter().map(|table| table.rows).sum()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RestoreReport {
    pub tables: usize,
    pub rows: u64,
    pub elapsed_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HistoryReport {
    /// Tables whose rows must survive unchanged.
    pub append_only_tables: Vec<String>,
    /// Tables whose rows may change but whose keys must survive.
    pub identity_tables: Vec<String>,
    pub rows_checked: u64,
}

struct Inspection {
    schema_blake3: String,
    migrations: Vec<MigrationEntry>,
    tables: Vec<TableDigest>,
}

pub fn manifest_path(backup: &Path) -> PathBuf {
    let mut name = backup.as_os_str().to_owned();
    name.push(MANIFEST_SUFFIX);
    PathBuf::from(name)
}

/// Snapshot the database into `dest` and write its manifest next to it.
///
/// Neither `dest` nor its manifest may exist. The copy is verified before it is moved into place.
pub async fn create_backup(
    pool: &SqlitePool,
    dest: &Path,
    clock: impl Fn() -> Result<u64, StorageError>,
) -> Result<BackupManifest, StorageError> {
    let manifest_file = manifest_path(dest);
    refuse_existing(dest)?;
    refuse_existing(&manifest_file)?;
    let partial = partial_path(dest)?;
    // VACUUM INTO needs an absent or empty target: reserve it with owner-only permissions.
    drop(create_private(&partial)?);
    let result = async {
        let target = partial.to_str().ok_or(StorageError::BackupPath)?;
        let created_at = clock()?;
        sqlx::query("VACUUM INTO ?1")
            .bind(target)
            .execute(pool)
            .await?;
        File::open(&partial)?.sync_all()?;
        let inspection = inspect(&partial).await?;
        let (file_bytes, file_blake3) = digest_file(&partial)?;
        let manifest = BackupManifest {
            format: BACKUP_FORMAT.to_owned(),
            created_at,
            file_bytes,
            file_blake3,
            schema_blake3: inspection.schema_blake3,
            migrations: inspection.migrations,
            tables: inspection.tables,
        };
        let partial_manifest = partial_path(&manifest_file)?;
        let mut out = create_private(&partial_manifest)?;
        out.write_all(&serde_json::to_vec_pretty(&manifest)?)?;
        out.sync_all()?;
        drop(out);
        refuse_existing(dest)?;
        refuse_existing(&manifest_file)?;
        fs::rename(&partial, dest)?;
        fs::rename(&partial_manifest, &manifest_file)?;
        sync_parent(dest)?;
        Ok(manifest)
    }
    .await;
    if result.is_err() {
        let _ = fs::remove_file(&partial);
        if let Ok(partial_manifest) = partial_path(&manifest_file) {
            let _ = fs::remove_file(partial_manifest);
        }
    }
    result
}

pub fn read_manifest(backup: &Path) -> Result<BackupManifest, StorageError> {
    let file = File::open(manifest_path(backup))?;
    let mut bytes = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(StorageError::InvalidBackup(BackupFault::Manifest));
    }
    let manifest: BackupManifest = serde_json::from_slice(&bytes)
        .map_err(|_| StorageError::InvalidBackup(BackupFault::Manifest))?;
    if manifest.format != BACKUP_FORMAT {
        return Err(StorageError::InvalidBackup(BackupFault::Manifest));
    }
    Ok(manifest)
}

/// Check a backup file against its manifest without copying it.
pub async fn verify_backup(backup: &Path, manifest: &BackupManifest) -> Result<(), StorageError> {
    let digest = digest_file(backup)?;
    if digest != (manifest.file_bytes, manifest.file_blake3.clone()) {
        return Err(StorageError::InvalidBackup(BackupFault::FileDigest));
    }
    compare(&inspect(backup).await?, manifest)
}

/// Copy a verified backup to `dest`, which must not exist and must have no SQLite sidecars:
/// a stale WAL next to the restored file would be replayed into it.
pub async fn restore_backup(
    backup: &Path,
    manifest: &BackupManifest,
    dest: &Path,
) -> Result<RestoreReport, StorageError> {
    let started = Instant::now();
    refuse_existing(dest)?;
    for sidecar in SIDECARS {
        refuse_existing(&with_suffix(dest, sidecar))?;
    }
    let partial = partial_path(dest)?;
    // Reserved before the cleanup scope: a competing restore that cannot create the partial
    // file must not delete the one owned by this invocation.
    let mut out = create_private(&partial)?;
    let result = async {
        let mut input = File::open(backup)?;
        let mut hash = blake3::Hasher::new();
        let mut bytes = 0u64;
        let mut buffer = vec![0; 1 << 16];
        loop {
            let read = input.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            let chunk = buffer.get(..read).ok_or(StorageError::BackupPath)?;
            hash.update(chunk);
            out.write_all(chunk)?;
            bytes += read as u64;
        }
        out.sync_all()?;
        drop(out);
        // The digest covers the bytes written, not a second read of the source.
        if (bytes, hash.finalize().to_hex().to_string())
            != (manifest.file_bytes, manifest.file_blake3.clone())
        {
            return Err(StorageError::InvalidBackup(BackupFault::FileDigest));
        }
        compare(&inspect(&partial).await?, manifest)?;
        refuse_existing(dest)?;
        fs::rename(&partial, dest)?;
        sync_parent(dest)?;
        Ok(())
    }
    .await;
    if let Err(error) = result {
        let _ = fs::remove_file(&partial);
        return Err(error);
    }
    Ok(RestoreReport {
        tables: manifest.tables.len(),
        rows: manifest.rows(),
        elapsed_ms: u64::try_from(started.elapsed().as_millis())?,
    })
}

/// Confirm that nothing protected from deletion in `restored` is missing from `live`.
///
/// Tables are classified by their triggers, so tables created by later migrations are covered
/// without listing them here. An unconditional `BEFORE DELETE` trigger that aborts protects row
/// identity: every primary key of the copy must still exist. If an unconditional `BEFORE UPDATE`
/// trigger also protects every column, the whole row must still exist unchanged. Tables guarded
/// only by conditional (`WHEN`) or column (`UPDATE OF`) triggers are not checked.
pub async fn check_history(live: &Path, restored: &Path) -> Result<HistoryReport, StorageError> {
    let mut connection = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(live)
            .busy_timeout(std::time::Duration::from_secs(5)),
    )
    .await?;
    let target = restored.to_str().ok_or(StorageError::BackupPath)?;
    sqlx::query("ATTACH DATABASE ?1 AS restored")
        .bind(target)
        .execute(&mut connection)
        .await?;
    let triggers: Vec<(String, String)> = sqlx::query_as(
        "SELECT tbl_name, sql FROM restored.sqlite_master
         WHERE type = 'trigger' AND sql IS NOT NULL ORDER BY tbl_name, name",
    )
    .fetch_all(&mut connection)
    .await?;
    // (table, no unconditional delete, no unconditional update)
    let mut guards: Vec<(String, bool, bool)> = Vec::new();
    for (table, sql) in &triggers {
        let (delete, update) = match guard(sql) {
            Some(Guard::Delete) => (true, false),
            Some(Guard::Update) => (false, true),
            None => continue,
        };
        match guards.iter_mut().find(|(name, _, _)| name == table) {
            Some(entry) => {
                entry.1 |= delete;
                entry.2 |= update;
            }
            None => guards.push((table.clone(), delete, update)),
        }
    }
    let mut append_only_tables = Vec::new();
    let mut identity_tables = Vec::new();
    let mut rows_checked = 0;
    for (table, delete, update) in guards {
        if !delete {
            continue;
        }
        let columns: Vec<(String, i64)> = sqlx::query_as(
            "SELECT name, pk FROM pragma_table_info(?1, 'restored') ORDER BY pk, cid",
        )
        .bind(&table)
        .fetch_all(&mut connection)
        .await?;
        let selected: Vec<&String> = columns
            .iter()
            .filter(|(_, pk)| update || *pk > 0)
            .map(|(name, _)| name)
            .collect();
        if selected.is_empty() {
            continue;
        }
        let list = selected
            .iter()
            .map(|column| quote_identifier(column))
            .collect::<Vec<_>>()
            .join(", ");
        let name = quote_identifier(&table);
        let (missing, rows): (i64, i64) = sqlx::query_as(&format!(
            "SELECT
                (SELECT count(*) FROM (SELECT {list} FROM restored.{name}
                                       EXCEPT SELECT {list} FROM main.{name})),
                (SELECT count(*) FROM restored.{name})"
        ))
        .fetch_one(&mut connection)
        .await
        .map_err(|_| StorageError::InvalidBackup(BackupFault::History))?;
        if missing != 0 {
            return Err(StorageError::InvalidBackup(BackupFault::History));
        }
        rows_checked += u64::try_from(rows)?;
        if update {
            append_only_tables.push(table);
        } else {
            identity_tables.push(table);
        }
    }
    connection.close().await?;
    Ok(HistoryReport {
        append_only_tables,
        identity_tables,
        rows_checked,
    })
}

/// What a single unconditional, aborting trigger forbids.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Guard {
    Delete,
    Update,
}

fn guard(sql: &str) -> Option<Guard> {
    // Whitespace, including newlines before WHEN, is normalized before matching.
    let normalized = sql
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_uppercase()
        .replace("RAISE (", "RAISE(")
        .replace("( ABORT", "(ABORT");
    if !normalized.contains("RAISE(ABORT") || normalized.contains(" WHEN ") {
        return None;
    }
    if normalized.contains(" BEFORE DELETE ON ") {
        Some(Guard::Delete)
    } else if normalized.contains(" BEFORE UPDATE ON ") {
        Some(Guard::Update)
    } else {
        None
    }
}

fn compare(inspection: &Inspection, manifest: &BackupManifest) -> Result<(), StorageError> {
    if inspection.migrations != manifest.migrations {
        return Err(StorageError::InvalidBackup(BackupFault::Migrations));
    }
    if inspection.schema_blake3 != manifest.schema_blake3 {
        return Err(StorageError::InvalidBackup(BackupFault::Schema));
    }
    if inspection.tables != manifest.tables {
        return Err(StorageError::InvalidBackup(BackupFault::Tables));
    }
    Ok(())
}

async fn inspect(path: &Path) -> Result<Inspection, StorageError> {
    // Immutable: no WAL or SHM files are created and nothing is written to the copy.
    let mut connection = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(path)
            .read_only(true)
            .immutable(true),
    )
    .await?;
    let integrity: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_all(&mut connection)
        .await?;
    if integrity != ["ok"] {
        return Err(StorageError::InvalidBackup(BackupFault::Integrity));
    }
    if sqlx::query("PRAGMA foreign_key_check")
        .fetch_optional(&mut connection)
        .await?
        .is_some()
    {
        return Err(StorageError::InvalidBackup(BackupFault::ForeignKeys));
    }
    let migrations = migrations(&mut connection).await?;
    let schema_blake3 = schema_digest(&mut connection).await?;
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master
         WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .fetch_all(&mut connection)
    .await?;
    let mut tables = Vec::with_capacity(names.len());
    for name in names {
        tables.push(table_digest(&mut connection, name).await?);
    }
    connection.close().await?;
    Ok(Inspection {
        schema_blake3,
        migrations,
        tables,
    })
}

async fn migrations(
    connection: &mut SqliteConnection,
) -> Result<Vec<MigrationEntry>, StorageError> {
    let rows = sqlx::query(
        "SELECT version, lower(hex(checksum)) AS checksum, success
         FROM _sqlx_migrations ORDER BY version",
    )
    .fetch_all(&mut *connection)
    .await
    .map_err(|_| StorageError::InvalidBackup(BackupFault::Migrations))?;
    let embedded: Vec<MigrationEntry> = MIGRATOR
        .iter()
        .filter(|migration| migration.migration_type.is_up_migration())
        .map(|migration| MigrationEntry {
            version: migration.version,
            checksum: hex(&migration.checksum),
        })
        .collect();
    let mut applied = Vec::with_capacity(rows.len());
    for row in rows {
        if !row.try_get::<bool, _>("success")? {
            return Err(StorageError::InvalidBackup(BackupFault::Migrations));
        }
        applied.push(MigrationEntry {
            version: row.try_get("version")?,
            checksum: row.try_get("checksum")?,
        });
    }
    // A backup from a newer binary, or with edited migrations, cannot be opened safely here.
    if applied.is_empty() || !embedded.starts_with(&applied) {
        return Err(StorageError::InvalidBackup(BackupFault::Migrations));
    }
    Ok(applied)
}

async fn schema_digest(connection: &mut SqliteConnection) -> Result<String, StorageError> {
    let rows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT type, name, tbl_name, sql FROM sqlite_master
         WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
    )
    .fetch_all(&mut *connection)
    .await?;
    let mut hash = blake3::Hasher::new();
    hash.update(b"prometheus-schema/1\0");
    for (kind, name, table, sql) in &rows {
        for field in [kind, name, table, sql.as_deref().unwrap_or_default()] {
            framed(&mut hash, field.as_bytes());
        }
    }
    Ok(hash.finalize().to_hex().to_string())
}

/// Rows are rendered as SQL literals and sorted, so the digest does not depend on rowids,
/// which `VACUUM` may renumber.
async fn table_digest(
    connection: &mut SqliteConnection,
    name: String,
) -> Result<TableDigest, StorageError> {
    let columns: Vec<String> =
        sqlx::query_scalar("SELECT name FROM pragma_table_info(?1) ORDER BY cid")
            .bind(&name)
            .fetch_all(&mut *connection)
            .await?;
    let rendered = columns
        .iter()
        .map(|column| format!("quote({})", quote_identifier(column)))
        .collect::<Vec<_>>()
        .join(" || ',' || ");
    let query = format!(
        "SELECT {rendered} AS row FROM {} ORDER BY row",
        quote_identifier(&name)
    );
    let mut hash = blake3::Hasher::new();
    hash.update(b"prometheus-table/1\0");
    framed(&mut hash, name.as_bytes());
    let mut rows = 0u64;
    let mut stream = sqlx::query_scalar::<_, String>(&query).fetch(&mut *connection);
    while let Some(row) = stream.try_next().await? {
        framed(&mut hash, row.as_bytes());
        rows += 1;
    }
    Ok(TableDigest {
        name,
        rows,
        blake3: hash.finalize().to_hex().to_string(),
    })
}

fn framed(hash: &mut blake3::Hasher, bytes: &[u8]) {
    hash.update(&(bytes.len() as u64).to_le_bytes());
    hash.update(bytes);
}

fn quote_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn digest_file(path: &Path) -> Result<(u64, String), StorageError> {
    let mut input = File::open(path)?;
    let mut hash = blake3::Hasher::new();
    let bytes = std::io::copy(&mut input, &mut hash)?;
    Ok((bytes, hash.finalize().to_hex().to_string()))
}

fn refuse_existing(path: &Path) -> Result<(), StorageError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(StorageError::BackupTargetExists),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// A hidden sibling, so the partial file is on the same filesystem and the rename is atomic.
fn partial_path(path: &Path) -> Result<PathBuf, StorageError> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(StorageError::BackupPath)?;
    Ok(path.with_file_name(format!(".{name}.partial")))
}

fn create_private(path: &Path) -> Result<File, StorageError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

fn sync_parent(path: &Path) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{guard, Guard};

    #[test]
    fn conditional_triggers_are_not_guards_whatever_the_whitespace() {
        assert_eq!(
            guard("CREATE TRIGGER t BEFORE DELETE ON x\nBEGIN SELECT RAISE(ABORT, 'no'); END"),
            Some(Guard::Delete)
        );
        assert_eq!(
            guard("CREATE TRIGGER t BEFORE  UPDATE\tON x BEGIN SELECT RAISE (ABORT, 'no'); END"),
            Some(Guard::Update)
        );
        for conditional in [
            "CREATE TRIGGER t BEFORE DELETE ON x\nWHEN OLD.k = 1\nBEGIN SELECT RAISE(ABORT, 'no'); END",
            "CREATE TRIGGER t BEFORE DELETE ON x\tWHEN\tOLD.k = 1 BEGIN SELECT RAISE(ABORT, 'no'); END",
            "CREATE TRIGGER t BEFORE UPDATE OF k ON x BEGIN SELECT RAISE(ABORT, 'no'); END",
            "CREATE TRIGGER t AFTER DELETE ON x BEGIN SELECT RAISE(ABORT, 'no'); END",
            "CREATE TRIGGER t BEFORE DELETE ON x BEGIN SELECT RAISE(IGNORE); END",
        ] {
            assert_eq!(guard(conditional), None, "{conditional}");
        }
    }
}
