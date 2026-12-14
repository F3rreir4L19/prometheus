//! Analysis calibration (ADR 0015, M7d): record what an analyzer concluded before a person judged
//! the candidate, record the person's verdict, and compare the two with counts only.

use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use clap::{Args, Subcommand, ValueEnum};
use sqlx::SqlitePool;
use storage::{
    calibration_report, open_local, record_disposition, record_verdict, unix_time_seconds,
    Disposition, Verdict,
};

use crate::database::{emit, emit_committed};

#[derive(Args)]
pub struct CalibrationArgs {
    #[command(subcommand)]
    command: CalibrationCommand,
}

#[derive(Subcommand)]
enum CalibrationCommand {
    /// Record an analyzer's disposition. Refused once a person judged or validated the candidate.
    Disposition {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        candidate: String,
        /// The rules or model profile and its version, e.g. `rules-1`.
        #[arg(long)]
        analyzer: String,
        #[arg(long, value_enum)]
        disposition: CliDisposition,
    },
    /// Record the reviewer's final verdict. `valid` needs the approved human validation;
    /// `invalid` closes the candidate.
    Verdict {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        candidate: String,
        #[arg(long)]
        reviewer: String,
        #[arg(long, value_enum)]
        verdict: CliVerdict,
    },
    /// Compare every analyzer with the verdicts, for one program or all of them.
    Report {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        program: Option<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CliDisposition {
    Dismiss,
    NeedsEvidence,
    NeedsHumanReview,
}

impl From<CliDisposition> for Disposition {
    fn from(value: CliDisposition) -> Self {
        match value {
            CliDisposition::Dismiss => Self::Dismiss,
            CliDisposition::NeedsEvidence => Self::NeedsEvidence,
            CliDisposition::NeedsHumanReview => Self::NeedsHumanReview,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliVerdict {
    Valid,
    Invalid,
}

impl From<CliVerdict> for Verdict {
    fn from(value: CliVerdict) -> Self {
        match value {
            CliVerdict::Valid => Self::Valid,
            CliVerdict::Invalid => Self::Invalid,
        }
    }
}

async fn existing(db: &Path) -> Result<SqlitePool> {
    if !db.is_file() {
        bail!("database does not exist");
    }
    Ok(open_local(db).await?)
}

impl CalibrationArgs {
    /// The database this command writes to. `report` only reads.
    pub fn written_database(&self) -> Option<&Path> {
        match &self.command {
            CalibrationCommand::Disposition { db, .. } | CalibrationCommand::Verdict { db, .. } => {
                Some(db)
            }
            CalibrationCommand::Report { .. } => None,
        }
    }
}

pub async fn run(args: CalibrationArgs) -> Result<()> {
    let written = args.written_database().is_some();
    let output = match args.command {
        CalibrationCommand::Disposition {
            db,
            candidate,
            analyzer,
            disposition,
        } => {
            let pool = existing(&db).await?;
            let recorded = record_disposition(
                &pool,
                &candidate,
                &analyzer,
                disposition.into(),
                unix_time_seconds,
            )
            .await?;
            serde_json::to_string(&recorded)?
        }
        CalibrationCommand::Verdict {
            db,
            candidate,
            reviewer,
            verdict,
        } => {
            let pool = existing(&db).await?;
            let recorded = record_verdict(
                &pool,
                &candidate,
                &reviewer,
                verdict.into(),
                unix_time_seconds,
            )
            .await?;
            serde_json::to_string(&recorded)?
        }
        CalibrationCommand::Report { db, program } => {
            let pool = existing(&db).await?;
            serde_json::to_string(&calibration_report(&pool, program.as_deref()).await?)?
        }
    };
    if written {
        emit_committed(output)
    } else {
        emit(output)
    }
}
