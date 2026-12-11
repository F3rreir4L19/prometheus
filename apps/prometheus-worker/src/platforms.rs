//! `import-platform-scope`: normalize an official platform scope into a version 1 document for
//! human review. Publication stays with `publish-scope` (ADR 0006).

use std::{
    env,
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{bail, ensure, Context, Result};
use clap::{Args, ValueEnum};
use domain::{PlatformKind, ProgramId, ScopeSnapshotId};
use runner::{PlatformApiClient, PlatformCredentials};
use scope_engine::platform::{
    import_platform_payload, PlatformImportAudit, PlatformImportOptions,
    MAX_PLATFORM_PAYLOAD_BYTES, MAX_PLATFORM_TTL_SECONDS,
};
use serde::Serialize;
use storage::unix_time_seconds;
use url::Url;

use crate::passive::read_bounded;

#[derive(Clone, Copy, ValueEnum)]
pub enum CliPlatform {
    Hackerone,
    Bugcrowd,
    Intigriti,
}

impl From<CliPlatform> for PlatformKind {
    fn from(value: CliPlatform) -> Self {
        match value {
            CliPlatform::Hackerone => Self::HackerOne,
            CliPlatform::Bugcrowd => Self::Bugcrowd,
            CliPlatform::Intigriti => Self::Intigriti,
        }
    }
}

#[derive(Args)]
pub struct ImportArgs {
    #[arg(long, value_enum)]
    platform: CliPlatform,
    /// Program handle (HackerOne), engagement ID (Bugcrowd) or program ID (Intigriti).
    #[arg(long)]
    program: String,
    /// Internal program ID. Defaults to `<platform>-<program>`.
    #[arg(long)]
    program_id: Option<String>,
    /// Snapshot ID. Defaults to `<program-id>-<unix-time>`.
    #[arg(long)]
    snapshot_id: Option<String>,
    /// Current head of the program, required to replace it with `publish-scope`.
    #[arg(long)]
    supersedes: Option<String>,
    #[arg(long, default_value_t = 86_400)]
    ttl_seconds: u64,
    /// Read a local payload instead of the platform API.
    #[arg(long)]
    fixture: Option<PathBuf>,
    /// Numeric HTTP loopback API origin for local rehearsals.
    #[arg(long, conflicts_with = "fixture")]
    api_loopback_origin: Option<Url>,
    /// Emit the document even when some exclusions cannot be compiled.
    #[arg(long)]
    accept_unresolved_exclusions: bool,
    /// Where to write the normalized document. The file must not exist.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Serialize)]
struct ImportReport<'a> {
    platform: &'static str,
    program_id: &'a str,
    scope_snapshot_id: &'a str,
    scope_blake3: &'a str,
    payload_blake3: &'a str,
    origin: &'a str,
    valid_from: u64,
    expires_at: u64,
    document: &'a Path,
    published: bool,
    audit: &'a PlatformImportAudit,
}

pub async fn import(args: ImportArgs) -> Result<()> {
    ensure!(
        (1..=MAX_PLATFORM_TTL_SECONDS).contains(&args.ttl_seconds),
        "--ttl-seconds must be between 1 and {MAX_PLATFORM_TTL_SECONDS}"
    );
    let platform: PlatformKind = args.platform.into();
    let (payload, origin) = match &args.fixture {
        Some(path) => (
            read_bounded(path, MAX_PLATFORM_PAYLOAD_BYTES)?,
            "fixture".to_owned(),
        ),
        None => {
            let credentials = credentials_from_env(platform)?;
            let client = match &args.api_loopback_origin {
                Some(origin) => PlatformApiClient::with_loopback(origin.clone(), credentials)?,
                None => PlatformApiClient::new(credentials)?,
            };
            let fetched = client.fetch_scope(&args.program).await?;
            (fetched.payload, fetched.origin)
        }
    };

    let now = unix_time_seconds()?;
    let program_id = args
        .program_id
        .unwrap_or_else(|| format!("{}-{}", platform.as_str(), sanitize(&args.program)));
    let snapshot_id = args
        .snapshot_id
        .unwrap_or_else(|| format!("{program_id}-{now}"));
    let import = import_platform_payload(
        &payload,
        PlatformImportOptions {
            platform,
            program_id: ProgramId(program_id),
            snapshot_id: ScopeSnapshotId(snapshot_id),
            external_program_id: args.program,
            origin,
            valid_from: now,
            expires_at: now.saturating_add(args.ttl_seconds),
            supersedes_id: args.supersedes.map(ScopeSnapshotId),
            accept_unresolved_exclusions: args.accept_unresolved_exclusions,
        },
    )?;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args.out)
        .context("could not create the output document (it must not exist)")?;
    file.write_all(&import.document)
        .and_then(|()| file.sync_all())
        .context("could not write the output document")?;

    let snapshot = import.engine.snapshot();
    let Some(provenance) = snapshot.platform.as_ref() else {
        bail!("normalized document lost its platform provenance");
    };
    let digest = import.engine.source_hash().to_hex();
    println!(
        "{}",
        serde_json::to_string(&ImportReport {
            platform: platform.as_str(),
            program_id: &snapshot.program_id.0,
            scope_snapshot_id: &snapshot.id.0,
            scope_blake3: digest.as_str(),
            payload_blake3: &provenance.payload_blake3,
            origin: &provenance.origin,
            valid_from: snapshot.valid_from,
            expires_at: snapshot.expires_at,
            document: &args.out,
            published: false,
            audit: &import.audit,
        })?
    );
    Ok(())
}

fn credentials_from_env(platform: PlatformKind) -> Result<PlatformCredentials> {
    let var = |name: &str| {
        env::var(name)
            .ok()
            .filter(|value| !value.trim().is_empty())
            .with_context(|| format!("{name} is not set; use --fixture or the manual flow"))
    };
    Ok(match platform {
        PlatformKind::HackerOne => PlatformCredentials::HackerOne {
            username: var("HACKERONE_API_USERNAME")?,
            token: var("HACKERONE_API_TOKEN")?,
        },
        PlatformKind::Bugcrowd => PlatformCredentials::Bugcrowd {
            token: var("BUGCROWD_API_TOKEN")?,
        },
        PlatformKind::Intigriti => PlatformCredentials::Intigriti {
            token: var("INTIGRITI_API_TOKEN")?,
        },
    })
}

fn sanitize(raw: &str) -> String {
    raw.chars()
        .take(100)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}
