//! Assisted report drafts (ADR 0013). The worker saves a draft and renders it for the operator.
//! It never submits a report and has no route to a platform: the operator does that.

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use domain::TriageState;
use storage::{
    load_report, open_local, save_report_draft, state_label, unix_time_seconds, ClaimSection,
    ReportDraft, ReportView,
};

use crate::database::after_commit;

const MAX_DRAFT_BYTES: u64 = 512 * 1024;

#[derive(Args)]
pub struct ReportArgs {
    #[command(subcommand)]
    command: ReportCommand,
}

#[derive(Subcommand)]
enum ReportCommand {
    /// Save a JSON draft as the candidate's next revision. Every claim must cite its evidence.
    Draft {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        candidate: String,
        #[arg(long)]
        file: PathBuf,
    },
    /// Print the newest draft with the evidence each claim cites.
    Show {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        candidate: String,
        #[arg(long, value_enum, default_value = "markdown")]
        format: Format,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Markdown,
    Json,
}

fn read_draft(path: &Path) -> Result<ReportDraft> {
    let mut bytes = Vec::new();
    File::open(path)
        .context("could not open the draft")?
        .take(MAX_DRAFT_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("could not read the draft")?;
    if bytes.len() as u64 > MAX_DRAFT_BYTES {
        bail!("the draft exceeds {MAX_DRAFT_BYTES} bytes");
    }
    // Serde quotes the offending input in its message, and that input may hold a secret: keep
    // only its position and category.
    serde_json::from_slice(&bytes).map_err(|error| {
        anyhow!(
            "the draft is not a valid report document (line {}, column {}, {:?} error)",
            error.line(),
            error.column(),
            error.classify()
        )
    })
}

impl ReportArgs {
    /// The database this command writes to. `show` only reads.
    pub fn written_database(&self) -> Option<&Path> {
        match &self.command {
            ReportCommand::Draft { db, .. } => Some(db),
            ReportCommand::Show { .. } => None,
        }
    }
}

pub async fn run(args: ReportArgs) -> Result<()> {
    match args.command {
        ReportCommand::Draft {
            db,
            candidate,
            file,
        } => {
            let draft = read_draft(&file)?;
            let pool = existing(&db).await?;
            let saved = save_report_draft(&pool, &candidate, &draft, unix_time_seconds).await?;
            // The draft already committed: an output failure is not a failed write.
            after_commit(serde_json::to_string(&saved).map_err(Into::into))
                .map(|line| println!("{line}"))?;
        }
        ReportCommand::Show {
            db,
            candidate,
            format,
        } => {
            let pool = existing(&db).await?;
            let view = load_report(&pool, &candidate).await?;
            match format {
                Format::Json => println!("{}", serde_json::to_string(&view)?),
                Format::Markdown => print!("{}", markdown(&view)),
            }
        }
    }
    Ok(())
}

async fn existing(db: &Path) -> Result<sqlx::SqlitePool> {
    if !db.is_file() {
        bail!("database does not exist");
    }
    Ok(open_local(db).await?)
}

fn heading(section: ClaimSection) -> &'static str {
    match section {
        ClaimSection::Summary => "Summary",
        ClaimSection::Steps => "Steps to reproduce",
        ClaimSection::Impact => "Impact",
        ClaimSection::Remediation => "Remediation",
    }
}

/// One line of text as Markdown, so a claim cannot open a heading, list or block of its own.
fn inline(text: &str) -> String {
    text.split('\n')
        .map(|line| {
            let escaped: String = line
                .chars()
                .flat_map(|c| match c {
                    '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '#' | '|' => vec!['\\', c],
                    '\t' => vec![' '],
                    _ => vec![c],
                })
                .collect();
            escaped.trim().to_owned()
        })
        .collect::<Vec<_>>()
        .join("<br>")
}

pub fn markdown(view: &ReportView) -> String {
    let label = |id: &str| {
        view.evidence
            .iter()
            .position(|evidence| evidence.evidence_id == id)
            .map_or_else(|| "E?".to_owned(), |index| format!("E{}", index + 1))
    };
    let mut out = String::new();
    out.push_str(&format!("# {}\n\n", inline(&view.title)));
    out.push_str(
        "> Draft prepared by Prometheus for human review. Prometheus never submits reports: \
         the operator reviews, edits and submits it through the program's own channel.\n\n",
    );
    let approval = match (&view.state, &view.submission_approval) {
        (TriageState::HumanApprovedForSubmission, Some(approval)) => {
            format!("approved for manual submission (approval `{approval}`)")
        }
        _ => "not approved for submission".to_owned(),
    };
    out.push_str(&format!(
        "- Program: `{}`\n- Asset: `{}` `{}`\n- Finding type: `{}`\n- State: `{}`, {}\n\
         - Draft: revision {}, `{}`\n\n",
        view.program_id,
        view.asset_kind,
        view.asset_key,
        view.finding_type,
        state_label(view.state),
        approval,
        view.revision,
        view.blob_ref,
    ));
    for section in [
        ClaimSection::Summary,
        ClaimSection::Steps,
        ClaimSection::Impact,
        ClaimSection::Remediation,
    ] {
        let claims: Vec<_> = view
            .claims
            .iter()
            .filter(|claim| claim.section == section)
            .collect();
        if claims.is_empty() {
            continue;
        }
        out.push_str(&format!("## {}\n\n", heading(section)));
        for (index, claim) in claims.iter().enumerate() {
            let refs: Vec<String> = claim
                .evidence
                .iter()
                .map(|id| format!("[{}]", label(id)))
                .collect();
            let marker = if section == ClaimSection::Steps {
                format!("{}.", index + 1)
            } else {
                "-".to_owned()
            };
            out.push_str(&format!(
                "{marker} {} {}\n",
                inline(&claim.text),
                refs.join("")
            ));
        }
        out.push('\n');
    }
    out.push_str("## Evidence\n\n| Ref | Kind | Source | Observed at | Reproducibility | Content | Evidence ID |\n|---|---|---|---|---|---|---|\n");
    for (index, evidence) in view.evidence.iter().enumerate() {
        out.push_str(&format!(
            "| E{} | `{}` | `{}` | {} | {} | `{}` | `{}` |\n",
            index + 1,
            evidence.kind,
            evidence.source,
            evidence.observed_at,
            evidence.reproducibility,
            evidence.redacted_blob_ref,
            evidence.evidence_id,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use domain::TriageState;
    use storage::{CitedEvidence, ClaimSection, DraftClaim, ReportView};

    use super::markdown;

    fn view(text: &str, state: TriageState, approval: Option<&str>) -> ReportView {
        let evidence = |id: &str, source: &str| CitedEvidence {
            evidence_id: id.to_owned(),
            kind: "dns-answer".to_owned(),
            source: source.to_owned(),
            observation_id: format!("obs-{id}"),
            observed_at: 10,
            reproducibility: "deterministic".to_owned(),
            redacted_blob_ref: format!("blake3:{}", "1".repeat(64)),
        };
        ReportView {
            candidate_id: "c".to_owned(),
            program_id: "lab".to_owned(),
            asset_kind: "host".to_owned(),
            asset_key: "a.example.test".to_owned(),
            finding_type: "dangling-cname".to_owned(),
            state,
            report_id: "r".to_owned(),
            revision: 2,
            blob_ref: format!("blake3:{}", "2".repeat(64)),
            created_at: 50,
            title: "Takeover".to_owned(),
            claims: vec![
                DraftClaim {
                    key: "steps-1".to_owned(),
                    section: ClaimSection::Steps,
                    text: text.to_owned(),
                    evidence: vec!["e2".to_owned()],
                },
                DraftClaim {
                    key: "summary".to_owned(),
                    section: ClaimSection::Summary,
                    text: "The host is unclaimed.".to_owned(),
                    evidence: vec!["e1".to_owned(), "e2".to_owned()],
                },
            ],
            evidence: vec![evidence("e1", "local_inventory"), evidence("e2", "katana")],
            submission_approval: approval.map(str::to_owned),
        }
    }

    #[test]
    fn claims_carry_their_evidence_and_cannot_inject_markup() {
        let text = "Resolve it\n# Injected heading\n[link](http://x) <script>";
        let out = markdown(&view(text, TriageState::ReportReady, None));
        let summary = out.find("## Summary").unwrap_or(usize::MAX);
        let steps = out.find("## Steps to reproduce").unwrap_or(0);
        assert!(summary < steps, "sections keep their order\n{out}");
        assert!(out.contains("- The host is unclaimed. [E1][E2]\n"), "{out}");
        assert!(
            out.contains(
                "1. Resolve it<br>\\# Injected heading<br>\\[link\\](http://x) \\<script\\> [E2]\n"
            ),
            "{out}"
        );
        assert!(!out.contains("\n# Injected"));
        assert!(out.contains("| E2 | `dns-answer` | `katana` |"));
        assert!(out.contains("not approved for submission"));
        assert!(out.contains("Prometheus never submits reports"));
    }

    #[test]
    fn the_approval_is_shown_only_when_it_was_given() {
        let approved = markdown(&view(
            "Step.",
            TriageState::HumanApprovedForSubmission,
            Some("approval-7"),
        ));
        assert!(approved.contains("approved for manual submission (approval `approval-7`)"));
    }
}
