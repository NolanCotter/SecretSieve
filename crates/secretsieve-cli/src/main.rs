use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use globset::{Glob, GlobSetBuilder};
use secretsieve_core::{Finding, MarkerStyle, is_probably_binary, redact_stream};
use secretsieve_rules::{Config, explain};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use walkdir::WalkDir;

#[derive(Parser)]
#[command(
    name = "secretsieve",
    version,
    about = "Fast streaming secret redaction for CI logs and text"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Redact(FileArgs),
    Scan(ScanArgs),
    Pipe(PipeArgs),
    TestConfig { config: PathBuf },
    Explain { rule_id: String },
    GenerateConfig,
}
#[derive(Args, Clone)]
struct Common {
    #[arg(short, long)]
    config: Option<PathBuf>,
    #[arg(long)]
    allow_binary: bool,
    #[arg(long)]
    max_file_bytes: Option<u64>,
    #[arg(long)]
    max_files: Option<usize>,
}
#[derive(Args)]
struct FileArgs {
    #[command(flatten)]
    common: Common,
    #[arg(required = true)]
    files: Vec<PathBuf>,
    #[arg(short, long)]
    output: Option<PathBuf>,
    #[arg(short = 'i', long)]
    in_place: bool,
    #[arg(long)]
    backup: bool,
    #[arg(long)]
    length_preserving: bool,
    #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
    report: ReportFormat,
    #[arg(long)]
    github_annotations: bool,
}
#[derive(Args)]
struct ScanArgs {
    #[command(flatten)]
    common: Common,
    #[arg(required = true)]
    files: Vec<PathBuf>,
    #[arg(short, long, value_enum, default_value_t = ReportFormat::Text)]
    format: ReportFormat,
    #[arg(long)]
    github_annotations: bool,
}
#[derive(Args)]
struct PipeArgs {
    #[command(flatten)]
    common: Common,
    #[arg(long)]
    length_preserving: bool,
    #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
    report: ReportFormat,
}
#[derive(Clone, Copy, ValueEnum)]
enum ReportFormat {
    Text,
    Json,
    Sarif,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::GenerateConfig => print!("{}", Config::example()),
        Command::Explain { rule_id } => match explain(&rule_id) {
            Some(r) => println!(
                "{} ({:?})\n{}\nFalse positives: {}",
                r.id, r.confidence, r.description, r.false_positive_notes
            ),
            None => bail!("unknown built-in rule ID: {rule_id}"),
        },
        Command::TestConfig { config } => {
            let config = load_config(Some(config))?;
            let rules = config.compile().map_err(anyhow::Error::msg)?;
            println!(
                "configuration is valid; {} detector(s) enabled",
                rules.len()
            );
        }
        Command::Pipe(args) => {
            let config = load_config(args.common.config)?;
            let rules = config.compile().map_err(anyhow::Error::msg)?;
            let mut input = io::stdin().lock();
            let mut output = io::stdout().lock();
            let findings = redact_stream(
                &mut input,
                &mut output,
                "<stdin>",
                &rules,
                style(&config, args.length_preserving),
            )?;
            emit_report(&findings, args.report, &mut io::stderr().lock())?;
        }
        Command::Scan(args) => run_scan(args)?,
        Command::Redact(args) => run_redact(args)?,
    }
    Ok(())
}

fn load_config(path: Option<PathBuf>) -> Result<Config> {
    match path {
        Some(p) => Config::parse(
            &fs::read_to_string(&p)
                .with_context(|| format!("read configuration {}", p.display()))?,
        )
        .map_err(anyhow::Error::msg),
        None => Ok(Config::default()),
    }
}
fn style(config: &Config, length: bool) -> MarkerStyle {
    if length || config.marker_style.as_deref() == Some("length-preserving") {
        MarkerStyle::LengthPreserving
    } else {
        MarkerStyle::Tagged
    }
}
fn limits(common: &Common, c: &Config) -> (u64, usize) {
    (
        common
            .max_file_bytes
            .or(c.max_file_bytes)
            .unwrap_or(1 << 30),
        common.max_files.or(c.max_files).unwrap_or(10_000),
    )
}

fn collect_paths(inputs: &[PathBuf], common: &Common, config: &Config) -> Result<Vec<PathBuf>> {
    let (max_bytes, max_files) = limits(common, config);
    let filter = build_filter(config)?;
    let mut result = Vec::new();
    for input in inputs {
        let meta =
            fs::symlink_metadata(input).with_context(|| format!("inspect {}", input.display()))?;
        if meta.file_type().is_symlink() {
            eprintln!("secretsieve: skipping symlink {}", input.display());
            continue;
        }
        if meta.is_file() {
            maybe_add(input, &mut result, max_bytes, max_files, &filter)?;
        } else if meta.is_dir() {
            for entry in WalkDir::new(input)
                .follow_links(false)
                .into_iter()
                .filter_map(|x| x.ok())
            {
                if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                    continue;
                }
                maybe_add(entry.path(), &mut result, max_bytes, max_files, &filter)?;
            }
        }
    }
    Ok(result)
}
fn build_filter(config: &Config) -> Result<Option<(globset::GlobSet, globset::GlobSet)>> {
    if config.include.is_empty() && config.exclude.is_empty() {
        return Ok(None);
    }
    let build = |patterns: &[String]| -> Result<globset::GlobSet> {
        let mut b = GlobSetBuilder::new();
        for pattern in patterns {
            b.add(Glob::new(pattern).with_context(|| "invalid glob")?);
        }
        Ok(b.build()?)
    };
    Ok(Some((build(&config.include)?, build(&config.exclude)?)))
}
fn maybe_add(
    path: &Path,
    result: &mut Vec<PathBuf>,
    max_bytes: u64,
    max_files: usize,
    filter: &Option<(globset::GlobSet, globset::GlobSet)>,
) -> Result<()> {
    let size = fs::metadata(path)?.len();
    if size > max_bytes {
        eprintln!("secretsieve: skipping oversized file {}", path.display());
        return Ok(());
    }
    if let Some((include, exclude)) = filter {
        if (!include.is_empty() && !include.is_match(path)) || exclude.is_match(path) {
            return Ok(());
        }
    }
    if result.len() >= max_files {
        bail!("file traversal limit ({max_files}) exceeded");
    }
    result.push(path.to_owned());
    Ok(())
}

fn run_scan(args: ScanArgs) -> Result<()> {
    let config = load_config(args.common.config.clone())?;
    let rules = config.compile().map_err(anyhow::Error::msg)?;
    let mut findings = Vec::new();
    for path in collect_paths(&args.files, &args.common, &config)? {
        findings.extend(process_file(
            &path,
            &rules,
            MarkerStyle::Tagged,
            config.allow_binary || args.common.allow_binary,
            &mut io::sink(),
        )?);
    }
    emit_report(&findings, args.format, &mut io::stdout().lock())?;
    if args.github_annotations {
        annotations(&findings);
    }
    Ok(())
}
fn run_redact(args: FileArgs) -> Result<()> {
    if args.in_place && args.output.is_some() {
        bail!("--in-place and --output cannot be used together");
    }
    let config = load_config(args.common.config.clone())?;
    let rules = config.compile().map_err(anyhow::Error::msg)?;
    let paths = collect_paths(&args.files, &args.common, &config)?;
    if args.output.is_some() && paths.len() != 1 {
        bail!("--output requires exactly one input file to avoid output aliasing");
    }
    let mut findings = Vec::new();
    for path in &paths {
        let allow_binary = config.allow_binary || args.common.allow_binary;
        if args.in_place {
            findings.extend(redact_in_place(
                path,
                &rules,
                style(&config, args.length_preserving),
                allow_binary,
                args.backup,
            )?);
        } else if let Some(out) = &args.output {
            if same_file(path, out)? {
                bail!("refusing output that aliases input; use --in-place");
            }
            let mut writer = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(out)
                .with_context(|| "create output (refuses overwrite)")?;
            findings.extend(process_file(
                path,
                &rules,
                style(&config, args.length_preserving),
                allow_binary,
                &mut writer,
            )?);
        } else {
            let mut writer = io::stdout().lock();
            findings.extend(process_file(
                path,
                &rules,
                style(&config, args.length_preserving),
                allow_binary,
                &mut writer,
            )?);
        }
    }
    emit_report(&findings, args.report, &mut io::stderr().lock())?;
    if args.github_annotations {
        annotations(&findings);
    }
    Ok(())
}
fn process_file(
    path: &Path,
    rules: &[secretsieve_core::CompiledRule],
    style: MarkerStyle,
    allow_binary: bool,
    out: &mut dyn Write,
) -> Result<Vec<Finding>> {
    let mut file = File::open(path)?;
    let mut sample = vec![0; 8192];
    let used = file.read(&mut sample)?;
    sample.truncate(used);
    if !allow_binary && is_probably_binary(&sample) {
        eprintln!("secretsieve: skipping likely binary {}", path.display());
        return Ok(Vec::new());
    }
    let mut input = Cursor::new(sample).chain(file);
    Ok(redact_stream(
        &mut input,
        out,
        &path.display().to_string(),
        rules,
        style,
    )?)
}
fn redact_in_place(
    path: &Path,
    rules: &[secretsieve_core::CompiledRule],
    style: MarkerStyle,
    allow_binary: bool,
    backup: bool,
) -> Result<Vec<Finding>> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = NamedTempFile::new_in(dir)?;
    let findings = process_file(path, rules, style, allow_binary, &mut tmp)?;
    if findings.is_empty() {
        return Ok(findings);
    }
    if backup {
        fs::copy(path, PathBuf::from(format!("{}.bak", path.display())))
            .context("create requested backup")?;
    }
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(findings)
}
fn same_file(a: &Path, b: &Path) -> Result<bool> {
    if a == b {
        return Ok(true);
    }
    Ok(fs::canonicalize(a)
        .ok()
        .zip(fs::canonicalize(b).ok())
        .is_some_and(|(x, y)| x == y))
}
fn emit_report(findings: &[Finding], format: ReportFormat, out: &mut dyn Write) -> Result<()> {
    match format {
        ReportFormat::Text => {
            for f in findings {
                writeln!(
                    out,
                    "{}:{}:{}: {} ({:?}, {} bytes)",
                    f.file, f.line, f.column, f.rule_id, f.confidence, f.match_length
                )?;
            }
        }
        ReportFormat::Json => writeln!(out, "{}", secretsieve_report::json(findings)?)?,
        ReportFormat::Sarif => writeln!(out, "{}", secretsieve_report::sarif(findings)?)?,
    }
    Ok(())
}
fn annotations(findings: &[Finding]) {
    for f in findings {
        eprintln!(
            "::warning file={},line={},col={},title=SecretSieve {}::Sensitive value detected",
            f.file, f.line, f.column, f.rule_id
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    #[test]
    fn symlink_is_not_collected() {
        let d = tempdir().unwrap();
        let source = d.path().join("a.txt");
        fs::write(&source, "token=not-a-real-token").unwrap();
        let link = d.path().join("link.txt");
        std::os::unix::fs::symlink(&source, &link).unwrap();
        assert!(
            collect_paths(
                &[link],
                &Common {
                    config: None,
                    allow_binary: false,
                    max_file_bytes: None,
                    max_files: None
                },
                &Config::default()
            )
            .unwrap()
            .is_empty()
        );
    }
    #[test]
    fn likely_binary_file_is_skipped() {
        let d = tempdir().unwrap();
        let path = d.path().join("binary.dat");
        fs::write(&path, b"x\0token=not-a-real-token").unwrap();
        let rules = Config::default().compile().unwrap();
        let mut out = Vec::new();
        assert!(
            process_file(&path, &rules, MarkerStyle::Tagged, false, &mut out)
                .unwrap()
                .is_empty()
        );
        assert!(out.is_empty());
    }
}
