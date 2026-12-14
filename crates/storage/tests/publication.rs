//! Issue #4: a failed rule insert leaves the active revision intact; success seals the snapshot.

use domain::ProgramId;
use scope_engine::ScopeEngine;
use storage::{active_snapshot_id, open_in_memory, publish_reviewed_scope, StorageError};

fn revision(id: &str, previous: Option<&str>, second_rule: &str) -> anyhow::Result<ScopeEngine> {
    Ok(ScopeEngine::from_yaml(
        format!(
            "version: 1
snapshot:
  id: {id}
  program_id: lab
  source: manual_reviewed
  valid_from: 1
  expires_at: 100
  supersedes_id: {}
  rules:
    - {{ id: allow, effect: allow, kind: wildcard, target: '*.example.test', actions: [http] }}
    - {{ id: {second_rule}, effect: deny, kind: domain, target: admin.example.test, actions: [http] }}
",
            previous.unwrap_or("null")
        )
        .as_bytes(),
    )?)
}

#[tokio::test]
async fn failed_rule_insert_keeps_the_active_revision() -> anyhow::Result<()> {
    let pool = open_in_memory().await?;
    let program = ProgramId("lab".into());
    let first = revision("r1", None, "deny")?;
    publish_reviewed_scope(&pool, &first, || Ok(2)).await?;

    // Make the second rule of the next revision fail after the snapshot row and first rule.
    sqlx::query(
        "CREATE TEMP TRIGGER fail_rule BEFORE INSERT ON scope_rules WHEN NEW.id = 'boom'
         BEGIN SELECT RAISE(ABORT, 'injected rule failure'); END",
    )
    .execute(&pool)
    .await?;
    let failing = revision("r2", Some("r1"), "boom")?;
    assert!(matches!(
        publish_reviewed_scope(&pool, &failing, || Ok(3)).await,
        Err(StorageError::Sqlite(_))
    ));
    assert_eq!(
        active_snapshot_id(&pool, &program, 3).await?,
        Some(first.snapshot_id().clone())
    );
    for table in [
        "scope_snapshots WHERE id = 'r2'",
        "scope_rules WHERE scope_snapshot_id = 'r2'",
        "scope_publications WHERE scope_snapshot_id = 'r2'",
    ] {
        let count: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
            .fetch_one(&pool)
            .await?;
        assert_eq!(count, 0, "{table}");
    }

    // Without the fault the same revision publishes and is sealed.
    sqlx::query("DROP TRIGGER fail_rule").execute(&pool).await?;
    publish_reviewed_scope(&pool, &failing, || Ok(4)).await?;
    assert_eq!(
        active_snapshot_id(&pool, &program, 4).await?,
        Some(failing.snapshot_id().clone())
    );
    let rules: i64 =
        sqlx::query_scalar("SELECT count(*) FROM scope_rules WHERE scope_snapshot_id = 'r2'")
            .fetch_one(&pool)
            .await?;
    assert_eq!(rules, 2);
    for statement in [
        "INSERT INTO scope_rules (id, scope_snapshot_id, ordinal, effect, target_type, target, action_policy_json, provenance)
         VALUES ('late', 'r2', 9, 'allow', 'domain', 'late.example.test', '[\"http\"]', 'manual_reviewed')",
        "UPDATE scope_rules SET target = 'other.example.test' WHERE scope_snapshot_id = 'r2'",
        "DELETE FROM scope_snapshots WHERE id = 'r1'",
    ] {
        assert!(sqlx::query(statement).execute(&pool).await.is_err(), "{statement}");
    }
    Ok(())
}
