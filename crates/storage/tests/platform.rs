//! Platform-native publication keeps provenance, refuses stale revisions and never rebinds a program.

use domain::{PlatformKind, ProgramId, ScopeSnapshotId};
use scope_engine::{
    platform::{import_platform_payload, PlatformImportOptions},
    ScopeEngine,
};
use storage::{open_in_memory, publish_reviewed_scope, StorageError};

const INTIGRITI: &[u8] = include_bytes!("../../../examples/platforms/intigriti-domains.json");

fn imported(id: &str, previous: Option<&str>, external: &str) -> anyhow::Result<ScopeEngine> {
    Ok(import_platform_payload(
        INTIGRITI,
        PlatformImportOptions {
            platform: PlatformKind::Intigriti,
            program_id: ProgramId("acme".into()),
            snapshot_id: ScopeSnapshotId(id.into()),
            external_program_id: external.into(),
            origin: "api:v1/programs/acme/domains/c0ffee00-0000-4000-8000-000000000007".into(),
            valid_from: 10,
            expires_at: 1_000,
            supersedes_id: previous.map(|p| ScopeSnapshotId(p.into())),
            accept_unresolved_exclusions: false,
        },
    )?
    .engine)
}

#[tokio::test]
async fn platform_revisions_keep_provenance_and_refuse_stale_or_rebound_programs(
) -> anyhow::Result<()> {
    let pool = open_in_memory().await?;
    let first = imported("acme-1", None, "acme")?;
    assert!(publish_reviewed_scope(&pool, &first, || Ok(20))
        .await?
        .is_some());

    let (platform, external): (String, String) =
        sqlx::query_as("SELECT platform, external_program_id FROM programs WHERE id = 'acme'")
            .fetch_one(&pool)
            .await?;
    assert_eq!(
        (platform.as_str(), external.as_str()),
        ("intigriti", "acme")
    );
    let (source, origin, payload): (String, String, String) = sqlx::query_as(
        "SELECT source, platform_origin, platform_payload_blake3 FROM scope_snapshots WHERE id = 'acme-1'",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(source, "platform_native");
    assert!(origin.starts_with("api:v1/programs/acme/domains/"));
    assert_eq!(payload, blake3::hash(INTIGRITI).to_hex().as_str());
    let unattributed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scope_rules WHERE scope_snapshot_id = 'acme-1'
         AND provenance NOT LIKE 'intigriti:domains:%'",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(unattributed, 0);

    let second = imported("acme-2", Some("acme-1"), "acme")?;
    assert!(publish_reviewed_scope(&pool, &second, || Ok(30))
        .await?
        .is_some());

    // A revision that does not supersede the current head is stale.
    let stale = imported("acme-3", Some("acme-1"), "acme")?;
    assert!(matches!(
        publish_reviewed_scope(&pool, &stale, || Ok(40)).await,
        Err(StorageError::RevisionConflict)
    ));

    // The program stays bound to its platform and external identifier.
    let rebound = imported("acme-4", Some("acme-2"), "other-program")?;
    assert!(matches!(
        publish_reviewed_scope(&pool, &rebound, || Ok(50)).await,
        Err(StorageError::ProgramMismatch)
    ));
    let manual = ScopeEngine::from_yaml(
        br#"version: 1
snapshot:
  id: acme-5
  program_id: acme
  source: manual_reviewed
  valid_from: 10
  expires_at: 1000
  supersedes_id: acme-2
  rules:
    - { id: lab, effect: allow, kind: domain, target: www.acme.test, actions: [passive] }
"#,
    )?;
    assert!(matches!(
        publish_reviewed_scope(&pool, &manual, || Ok(60)).await,
        Err(StorageError::ProgramMismatch)
    ));

    // Expired imports never publish.
    let expired = imported("acme-6", Some("acme-2"), "acme")?;
    assert!(matches!(
        publish_reviewed_scope(&pool, &expired, || Ok(1_000)).await,
        Err(StorageError::InactiveScope)
    ));
    Ok(())
}
