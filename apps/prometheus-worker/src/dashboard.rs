//! Operator dashboard (ADR 0014, M7c): one static HTML file of aggregated figures, with no script,
//! no external resource and no target names. It can be copied to the phone or opened anywhere.

use std::{
    fmt::Write as _,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use clap::{Args, ValueEnum};
use storage::{
    dashboard_metrics, open_local, unix_time_seconds, AnalyzerCalibration, DashboardMetrics,
    ProgramMetrics, Rate,
};

const DAY: u64 = 86_400;

#[derive(Args)]
pub struct DashboardArgs {
    #[arg(long)]
    db: PathBuf,
    /// Days of history the window figures cover.
    #[arg(long, default_value_t = 7)]
    days: u32,
    #[arg(long, value_enum, default_value = "html")]
    format: Format,
    /// Where to write the HTML file. JSON goes to standard output.
    #[arg(long, required_if_eq("format", "html"))]
    out: Option<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum Format {
    Html,
    Json,
}

pub async fn run(args: DashboardArgs) -> Result<()> {
    if !args.db.is_file() {
        bail!("database does not exist");
    }
    if let Some(out) = &args.out {
        refuse_database_paths(&args.db, out)?;
    }
    let pool = open_local(&args.db).await?;
    let metrics = dashboard_metrics(&pool, unix_time_seconds()?, args.days).await?;
    pool.close().await;
    match (args.format, args.out) {
        (Format::Json, _) => println!("{}", serde_json::to_string(&metrics)?),
        (Format::Html, Some(out)) => write_atomically(&out, render(&metrics).as_bytes())?,
        (Format::Html, None) => bail!("--out is required for the HTML dashboard"),
    }
    Ok(())
}

/// The dashboard must never replace the database it reads, its SQLite sidecars included, whatever
/// spelling of the path the operator used.
fn refuse_database_paths(db: &Path, out: &Path) -> Result<()> {
    let db = fs::canonicalize(db).context("could not resolve the database path")?;
    let name = out.file_name().context("--out needs a file name")?;
    let parent = match out.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let Ok(parent) = fs::canonicalize(parent) else {
        // A missing directory cannot hold the database; the write reports it.
        return Ok(());
    };
    let target = fs::canonicalize(parent.join(name)).unwrap_or_else(|_| parent.join(name));
    let mut guarded = vec![db.clone()];
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = db.clone().into_os_string();
        sidecar.push(suffix);
        guarded.push(PathBuf::from(sidecar));
    }
    if guarded.contains(&target) {
        bail!("--out must not name the database or its SQLite files");
    }
    Ok(())
}

/// Writes through a temporary file that only this run owns, then renames it into place, so a
/// reader or a concurrent run never sees a partial dashboard.
fn write_atomically(out: &Path, bytes: &[u8]) -> Result<()> {
    if out.is_dir() {
        bail!("--out names a directory");
    }
    let name = out
        .file_name()
        .and_then(|name| name.to_str())
        .context("--out needs a file name")?;
    let dir = match out.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let mut file = tempfile::Builder::new()
        .prefix(&format!(".{name}."))
        .suffix(".partial")
        .tempfile_in(dir)
        .context("could not create the dashboard")?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(out)
        .map_err(|error| error.error)
        .context("could not replace the dashboard")?;
    Ok(())
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// 1234567 -> "1.234.567", the pt-BR grouping.
fn number(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push('.');
        }
        out.push(digit);
    }
    out
}

fn bytes(value: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut amount = value as f64;
    let mut unit = 0;
    while amount >= 1024.0 && unit + 1 < UNITS.len() {
        amount /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{value} B")
    } else {
        format!("{amount:.1} {}", UNITS[unit]).replace('.', ",")
    }
}

fn duration(seconds: u64) -> String {
    let (days, hours, minutes) = (seconds / DAY, seconds % DAY / 3600, seconds % 3600 / 60);
    match (days, hours) {
        (0, 0) => format!("{minutes} min"),
        (0, _) => format!("{hours} h {minutes} min"),
        _ => format!("{days} d {hours} h"),
    }
}

/// Unix seconds as a UTC date and time (Howard Hinnant's civil-from-days).
fn timestamp(seconds: u64) -> String {
    let days = (seconds / DAY) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let rest = seconds % DAY;
    format!(
        "{day:02}/{month:02}/{year} {:02}:{:02} UTC",
        rest / 3600,
        rest % 3600 / 60
    )
}

#[derive(Clone, Copy)]
enum Status {
    Good,
    Warning,
    Critical,
}

/// A status always carries an icon and a word, never color alone.
fn status(kind: Status, label: &str) -> String {
    let (class, icon) = match kind {
        Status::Good => ("good", "✓"),
        Status::Warning => ("warning", "!"),
        Status::Critical => ("critical", "✕"),
    };
    format!(
        "<span class=\"status {class}\"><span class=\"icon\" aria-hidden=\"true\">{icon}</span>{}</span>",
        escape(label)
    )
}

fn scope_status(program: &ProgramMetrics, now: u64) -> String {
    match (program.scope_active, program.scope_expires_at) {
        (true, Some(until)) if until.saturating_sub(now) <= 7 * DAY => status(
            Status::Warning,
            &format!("Expira em {}", duration(until.saturating_sub(now))),
        ),
        (true, _) => status(Status::Good, "Ativo"),
        (false, Some(until)) if until <= now => status(Status::Critical, "Expirado"),
        (false, _) => status(Status::Critical, "Inativo"),
    }
}

fn wait_status(wait: Option<u64>) -> String {
    match wait {
        None => status(Status::Good, "Fila vazia"),
        Some(wait) if wait <= 2 * DAY => status(Status::Good, &duration(wait)),
        Some(wait) if wait <= 7 * DAY => status(Status::Warning, &duration(wait)),
        Some(wait) => status(Status::Critical, &duration(wait)),
    }
}

fn freshness(last: Option<u64>, now: u64) -> String {
    match last.map(|at| now.saturating_sub(at)) {
        None => status(Status::Critical, "Nunca observou"),
        Some(age) if age <= DAY => status(Status::Good, &format!("Há {}", duration(age))),
        Some(age) if age <= 7 * DAY => status(Status::Warning, &format!("Há {}", duration(age))),
        Some(age) => status(Status::Critical, &format!("Há {}", duration(age))),
    }
}

fn state_name(state: &str) -> &'static str {
    match state {
        "candidate" => "Candidato",
        "evidence_complete" => "Evidência completa",
        "human_review_required" => "Aguardando revisão",
        "approved_for_validation" => "Aprovado para validação",
        "human_validated" => "Validado por pessoa",
        "report_ready" => "Relatório pronto",
        "human_approved_for_submission" => "Aprovado para submissão manual",
        _ => "Outro",
    }
}

/// "2 de 3 (67%)", or a dash when nothing was judged yet.
fn rate(rate: Rate) -> String {
    if rate.of == 0 {
        return "—".to_owned();
    }
    let percent = (rate.hits * 100 + rate.of / 2) / rate.of;
    format!("{} de {} ({percent}%)", number(rate.hits), number(rate.of))
}

fn dismissal_status(analyzer: &AnalyzerCalibration) -> String {
    match analyzer.false_dismissals {
        0 if analyzer.judged == 0 => status(Status::Warning, "Sem vereditos"),
        0 => status(Status::Good, "Nenhum"),
        n => status(Status::Critical, &number(n)),
    }
}

fn sample_status(analyzer: &AnalyzerCalibration, min: u64) -> String {
    if analyzer.sufficient_sample {
        status(
            Status::Good,
            &format!("{} julgados", number(analyzer.judged)),
        )
    } else {
        status(
            Status::Warning,
            &format!("{} de {min} julgados", number(analyzer.judged)),
        )
    }
}

fn tile(label: &str, value: &str, note: &str) -> String {
    format!(
        "<div class=\"tile\"><div class=\"label\">{}</div><div class=\"value\">{}</div><div class=\"note\">{}</div></div>",
        escape(label),
        escape(value),
        escape(note)
    )
}

/// The triage funnel as horizontal bars in one hue, in state order, value at the tip. Plain HTML
/// so it reflows on a phone; each row's tooltip names the state and its count.
fn funnel(rows: &[(&str, u64)]) -> String {
    let max = rows
        .iter()
        .map(|(_, count)| *count)
        .max()
        .unwrap_or(0)
        .max(1);
    let mut html =
        String::from("<div class=\"bars\" role=\"list\" aria-label=\"Achados por estado\">");
    for (state, count) in rows {
        let name = state_name(state);
        let share = *count as f64 / max as f64;
        let fill = if *count > 0 {
            format!("<span class=\"fill\" style=\"width:calc((100% - 64px) * {share:.4})\"></span>")
        } else {
            String::new()
        };
        let _ = write!(
            html,
            "<div class=\"bar-row\" role=\"listitem\" title=\"{name}: {count}\">\
             <span class=\"name\">{name}</span><span class=\"track\">{fill}\
             <span class=\"num\">{count}</span></span></div>",
            count = number(*count),
        );
    }
    html.push_str("</div>");
    html
}

const STYLE: &str = r#"
:root{color-scheme:light;--surface-1:#ffffff;--page:#f9f9f9;--text-primary:#191919;--text-secondary:#666666;
--grid:#e7e7e7;--axis:#c2c2c2;--border:rgba(11,11,11,0.10);--series-1:#257de0;--good:#0aac23;--warning:#fbb315;--critical:#dc3c3d;--on-warning:#0b0b0b;--on-status:#ffffff}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--surface-1:#191919;--page:#0b0b0b;--text-primary:#efefef;--text-secondary:#9c9c9c;
--grid:#303030;--axis:#474747;--border:rgba(255,255,255,0.10);--series-1:#338ced}}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--text-primary);font:15px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
.viz-root{max-width:1040px;margin:0 auto;padding:24px 16px 40px}
h1{font-size:20px;font-weight:600;margin:0}
h2{font-size:16px;font-weight:600;margin:0 0 12px}
.sub,.note,.label,th,footer{color:var(--text-secondary)}
.sub{margin:4px 0 20px}
.card{background:var(--surface-1);border:1px solid var(--border);border-radius:12px;padding:20px;margin-bottom:16px;min-width:0}
.hero .value{font-size:56px;font-weight:600;line-height:1.1}
.hero .label{font-size:15px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(180px,100%),1fr));gap:12px;margin-bottom:16px}
.tile{background:var(--surface-1);border:1px solid var(--border);border-radius:12px;padding:14px 16px;min-width:0}
.tile .value{font-size:26px;font-weight:600;margin:2px 0;overflow-wrap:anywhere}
.tile .note,.label{font-size:13px}
.bars{display:grid;gap:2px;max-width:720px}
.bar-row{display:grid;grid-template-columns:220px 1fr;gap:12px;align-items:center;min-height:32px;padding:0 6px;border-radius:6px}
.bar-row:hover{background:var(--grid)}
.bar-row .name{text-align:right;color:var(--text-secondary);font-size:13px}
.track{display:flex;align-items:center;gap:8px;height:28px;border-left:1px solid var(--axis)}
.fill{display:block;height:20px;min-width:5px;background:var(--series-1);border-radius:0 4px 4px 0}
.num{font-size:13px;font-variant-numeric:tabular-nums}
@media (max-width:560px){.bar-row{grid-template-columns:1fr;gap:2px;padding:4px 6px}.bar-row .name{text-align:left}}
details{margin-top:12px}
summary{cursor:pointer;color:var(--text-secondary);font-size:13px}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--grid);white-space:nowrap}
th{font-weight:500;font-size:13px}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
code{font:13px ui-monospace,SFMono-Regular,Menlo,monospace}
.status{display:inline-flex;align-items:center;gap:6px}
.status .icon{display:inline-flex;align-items:center;justify-content:center;width:16px;height:16px;border-radius:50%;font-size:11px;font-weight:700;color:var(--on-status)}
.good .icon{background:var(--good)}.warning .icon{background:var(--warning);color:var(--on-warning)}.critical .icon{background:var(--critical)}
footer{font-size:13px;margin-top:20px}
"#;

pub fn render(metrics: &DashboardMetrics) -> String {
    let now = metrics.generated_at;
    let sum = |field: fn(&ProgramMetrics) -> u64| metrics.programs.iter().map(field).sum::<u64>();
    let backlog = sum(|p| p.review_backlog);
    let oldest = metrics
        .programs
        .iter()
        .filter_map(|p| p.oldest_review_wait_seconds)
        .max();
    let active = metrics.programs.iter().filter(|p| p.scope_active).count();
    let mut states: Vec<(&str, u64)> = Vec::new();
    for program in &metrics.programs {
        for state in &program.states {
            match states.iter_mut().find(|(name, _)| *name == state.state) {
                Some(entry) => entry.1 += state.count,
                None => states.push((state.state.as_str(), state.count)),
            }
        }
    }
    let spend = if metrics.model_spend.is_empty() {
        ("0".to_owned(), "nenhuma chamada na janela".to_owned())
    } else {
        let amounts: Vec<String> = metrics
            .model_spend
            .iter()
            .map(|spend| {
                let currency = if spend.currency.is_empty() {
                    "?"
                } else {
                    &spend.currency
                };
                format!(
                    "{} {},{:06}",
                    currency,
                    number(spend.cost_microunits / 1_000_000),
                    spend.cost_microunits % 1_000_000
                )
            })
            .collect();
        let calls: u64 = metrics.model_spend.iter().map(|spend| spend.calls).sum();
        (amounts.join(" · "), format!("{} chamadas", number(calls)))
    };

    let mut html = String::new();
    let _ = write!(
        html,
        "<!DOCTYPE html><html lang=\"pt-BR\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\
         <title>Prometheus · Painel</title><style>{STYLE}</style></head><body><main class=\"viz-root\">\
         <h1>Prometheus · Painel</h1>\
         <p class=\"sub\">Gerado em {} · janela de {} dias desde {} · somente contagens agregadas</p>",
        timestamp(now),
        metrics.window_days,
        timestamp(metrics.window_start),
    );
    let _ = write!(
        html,
        "<section class=\"card hero\"><div class=\"label\">Achados aguardando revisão humana</div>\
         <div class=\"value\">{}</div><div class=\"note\">Espera mais antiga: {}</div></section>",
        number(backlog),
        wait_status(oldest),
    );
    html.push_str("<section class=\"tiles\">");
    html.push_str(&tile(
        "Programas com escopo ativo",
        &format!("{} de {}", active, metrics.programs.len()),
        "revisão publicada e válida agora",
    ));
    html.push_str(&tile("Ativos", &number(sum(|p| p.assets)), "no inventário"));
    html.push_str(&tile(
        "Observações",
        &number(sum(|p| p.observations_in_window)),
        "na janela",
    ));
    html.push_str(&tile(
        "Achados corroborados",
        &format!(
            "{} de {}",
            number(sum(|p| p.corroborated)),
            number(sum(|p| p.candidates))
        ),
        "com duas fontes independentes ou mais",
    ));
    html.push_str(&tile(
        "Relatórios aguardando aprovação",
        &number(sum(|p| p.awaiting_submission_approval)),
        &format!(
            "{} aprovados para submissão manual",
            number(sum(|p| p.approved_for_submission))
        ),
    ));
    html.push_str(&tile("Gasto com modelos", &spend.0, &spend.1));
    html.push_str("</section>");

    let _ = write!(
        html,
        "<section class=\"card\"><h2>Achados por estado</h2>{}<details><summary>Ver tabela</summary>\
         <div class=\"scroll\"><table><thead><tr><th>Estado</th><th class=\"n\">Achados</th></tr></thead><tbody>",
        funnel(&states)
    );
    for (state, count) in &states {
        let _ = write!(
            html,
            "<tr><td>{}</td><td class=\"n\">{}</td></tr>",
            state_name(state),
            number(*count)
        );
    }
    let _ = write!(
        html,
        "</tbody></table></div></details><p class=\"note\">{} fechado(s) como inválido(s) na revisão, fora do funil.</p></section>",
        number(sum(|p| p.closed_invalid))
    );

    html.push_str(
        "<section class=\"card\"><h2>Programas</h2><div class=\"scroll\"><table><thead><tr>\
         <th>Programa</th><th>Escopo</th><th class=\"n\">Ativos</th><th class=\"n\">Observações</th>\
         <th class=\"n\">Achados</th><th class=\"n\">Na revisão</th><th>Espera mais antiga</th>\
         <th class=\"n\">Rascunhos</th><th class=\"n\">Aprovados</th></tr></thead><tbody>",
    );
    if metrics.programs.is_empty() {
        html.push_str("<tr><td colspan=\"9\">Nenhum programa publicado.</td></tr>");
    }
    for program in &metrics.programs {
        let _ = write!(
            html,
            "<tr><td><code>{}</code></td><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td>\
             <td class=\"n\">{}</td><td class=\"n\">{}</td><td>{}</td><td class=\"n\">{}</td>\
             <td class=\"n\">{}</td></tr>",
            escape(&program.program_id),
            scope_status(program, now),
            number(program.assets),
            number(program.observations_in_window),
            number(program.candidates),
            number(program.review_backlog),
            wait_status(program.oldest_review_wait_seconds),
            number(program.drafts),
            number(program.approved_for_submission),
        );
    }
    html.push_str("</tbody></table></div></section>");

    html.push_str(
        "<section class=\"card\"><h2>Coletores</h2><div class=\"scroll\"><table><thead><tr>\
         <th>Coletor</th><th>Última observação</th><th class=\"n\">Execuções</th>\
         <th class=\"n\">Completas</th><th class=\"n\">Observações</th></tr></thead><tbody>",
    );
    if metrics.collectors.is_empty() {
        html.push_str("<tr><td colspan=\"5\">Nenhuma coleta registrada.</td></tr>");
    }
    for collector in &metrics.collectors {
        let _ = write!(
            html,
            "<tr><td><code>{}</code></td><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td>\
             <td class=\"n\">{}</td></tr>",
            escape(&collector.collector),
            freshness(collector.last_observed_at, now),
            number(collector.runs_in_window),
            number(collector.complete_runs_in_window),
            number(collector.observations_in_window),
        );
    }
    html.push_str("</tbody></table></div></section>");

    html.push_str(
        "<section class=\"card\"><h2>Calibração da análise</h2><div class=\"scroll\"><table>\
         <thead><tr><th>Analisador</th><th>Amostra</th><th>Concordância</th>\
         <th title=\"Válidos entre os escalados para revisão humana\">Escalados válidos</th><th title=\"Inválidos entre os descartados\">Descartes corretos</th>\
         <th title=\"Descartados pela análise e validados por pessoa\">Válidos descartados</th><th class=\"n\">Pendentes</th></tr></thead><tbody>",
    );
    if metrics.calibration.is_empty() {
        html.push_str("<tr><td colspan=\"7\">Nenhuma disposição registrada.</td></tr>");
    }
    for analyzer in &metrics.calibration {
        let _ = write!(
            html,
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
             <td class=\"n\">{}</td></tr>",
            escape(&analyzer.analyzer),
            sample_status(analyzer, storage::MIN_CALIBRATION_SAMPLE),
            rate(analyzer.agreement),
            rate(analyzer.escalation_precision),
            rate(analyzer.dismissal_precision),
            dismissal_status(analyzer),
            number(analyzer.recorded.saturating_sub(analyzer.judged)),
        );
    }
    html.push_str("</tbody></table></div></section>");

    let approvals = &metrics.approvals;
    let _ = write!(
        html,
        "<section class=\"tiles\">{}{}{}</section>",
        tile(
            "Aprovações pendentes",
            &number(approvals.pending),
            &format!(
                "{} consumidas · {} expiradas · {} rejeitadas",
                number(approvals.consumed),
                number(approvals.expired),
                number(approvals.rejected)
            ),
        ),
        tile(
            "Banco de dados",
            &bytes(metrics.database.bytes),
            &format!("{} livres", bytes(metrics.database.free_bytes)),
        ),
        tile("Submissão", "Manual", "o Prometheus não submete relatórios",),
    );
    html.push_str(
        "<footer>Contagens agregadas do banco local. O painel não traz hosts, URLs, \
         textos de afirmação nem conteúdo de evidência.</footer></main></body></html>\n",
    );
    html
}

#[cfg(test)]
mod tests {
    use storage::{DashboardMetrics, ProgramMetrics, StateCount};

    use super::{duration, number, render, timestamp};

    #[test]
    fn figures_are_formatted_for_reading() {
        assert_eq!(number(0), "0");
        assert_eq!(number(1_234_567), "1.234.567");
        assert_eq!(duration(90), "1 min");
        assert_eq!(duration(2 * 86_400 + 3 * 3600), "2 d 3 h");
        assert_eq!(timestamp(0), "01/01/1970 00:00 UTC");
        assert_eq!(timestamp(1_798_416_000), "28/12/2026 00:00 UTC");
    }

    #[test]
    fn the_page_is_self_contained_and_escapes_names() {
        let metrics = DashboardMetrics {
            generated_at: 1_000_000,
            window_days: 7,
            programs: vec![ProgramMetrics {
                program_id: "<script>x</script>".to_owned(),
                scope_active: true,
                scope_expires_at: Some(1_000_000 + 3 * 86_400),
                review_backlog: 2,
                oldest_review_wait_seconds: Some(9 * 86_400),
                states: vec![
                    StateCount {
                        state: "candidate".to_owned(),
                        count: 3,
                    },
                    StateCount {
                        state: "human_review_required".to_owned(),
                        count: 2,
                    },
                ],
                ..ProgramMetrics::default()
            }],
            ..DashboardMetrics::default()
        };
        let html = render(&metrics);
        assert!(!html.contains("<script"));
        assert!(html.contains("&lt;script&gt;"));
        for external in ["http://", "https://", "src=", "<link", "@import"] {
            assert!(!html.contains(external), "{external}");
        }
        assert!(html.contains("default-src 'none'"));
        assert!(html.contains("<div class=\"value\">2</div>"));
        assert!(html.contains("Expira em 3 d 0 h"));
        assert!(
            html.contains("status critical"),
            "a wait over a week is critical"
        );
        assert!(html.contains("title=\"Candidato: 3\""));
        assert!(html.contains("<td>Aguardando revisão</td><td class=\"n\">2</td>"));
    }
}
