use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use bta_engine::data::{self, Disabled};
use bta_engine::{Engine, Progress, Summary, update};

const USAGE: &str = "bta-cli: BTA's command-line tool. It only reads files; it never changes or deletes them.

  bta-cli update [abuse.ch-key]     Download YARA Forge rules (and MalwareBazaar hashes with a key)
  bta-cli scan <path>...            Scan files or folders and list what BTA finds
  bta-cli fpcheck [path]...         Scan clean files and switch off every rule that fires on them
                                    (default: System32, SysWOW64, Program Files, Program Files (x86))
  bta-cli fpcheck --reset [path]... Same, but forget earlier results first
  bta-cli import-hashes <file>      Use the SHA-256 hashes in a text, CSV or zip file as known malware
  bta-cli info                      Show what threat data BTA has

Data folder: %LOCALAPPDATA%\\BTA\\data";

const TEST_RULES: [&str; 3] = ["BTA_Test_File", "EICAR_Test_File", "Known_Malware_Hash"];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = data::default_dir();
    let rest = args.get(1..).unwrap_or(&[]);
    let result = match args.first().map(String::as_str) {
        Some("update") => update_data(&dir, rest.first().cloned().or_else(|| std::env::var("BTA_ABUSE_KEY").ok())),
        Some("scan") if !rest.is_empty() => scan(&dir, rest),
        Some("fpcheck") => fpcheck(&dir, rest),
        Some("import-hashes") if rest.len() == 1 => import(&dir, &rest[0]),
        Some("info") => info(&dir),
        _ => {
            println!("{USAGE}");
            Ok(())
        }
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn update_data(dir: &Path, key: Option<String>) -> Result<(), String> {
    println!("Downloading YARA Forge core rules…");
    let forge = update::yara_forge(dir)?;
    println!("  {} rules", forge.count);
    if let Some(key) = key.filter(|k| !k.trim().is_empty()) {
        println!("Downloading MalwareBazaar's recent hashes…");
        match update::malwarebazaar_recent(dir, &key) {
            Ok(s) => println!("  {} hashes", s.count),
            Err(e) => println!("  skipped: {e}"),
        }
    }
    println!("Compiling rules…");
    let started = Instant::now();
    let engine = Engine::load(dir, false);
    print_stats(&engine);
    println!("  compiled in {:.1} s", started.elapsed().as_secs_f64());
    Ok(())
}

fn print_stats(engine: &Engine) {
    let s = engine.stats();
    println!(
        "  rules: {} built in, {} downloaded, {} couldn't be compiled, {} switched off\n  known-malware hashes: {}",
        s.builtin_rules, s.external_rules, s.failed_rules, s.disabled, s.hashes
    );
}

fn progress_printer() -> impl Fn(&Progress) + Sync {
    let last = Mutex::new(Instant::now());
    move |p: &Progress| {
        let mut last = last.lock().unwrap_or_else(|e| e.into_inner());
        if last.elapsed().as_millis() < 1000 {
            return;
        }
        *last = Instant::now();
        let current: String = p.current.chars().rev().take(70).collect::<Vec<_>>().into_iter().rev().collect();
        eprint!("\r  {} checked, {} skipped, {} found  …{current:<70}", p.scanned, p.skipped, p.detections);
        let _ = std::io::stderr().flush();
    }
}

fn run_scan(engine: &Engine, roots: &[PathBuf]) -> Summary {
    let never = AtomicBool::new(false);
    let summary = engine.scan(roots, &[data::default_dir()], &never, &progress_printer());
    eprintln!("\r{:<140}", "");
    summary
}

fn scan(dir: &Path, paths: &[String]) -> Result<(), String> {
    let engine = Engine::load(dir, false);
    let summary = run_scan(&engine, &paths.iter().map(PathBuf::from).collect::<Vec<_>>());
    for d in &summary.detections {
        println!("{:<10} {}  {}", d.severity, d.title, d.path);
    }
    println!(
        "{} files checked, {} skipped, {} couldn't be opened, {} found, {:.1} s",
        summary.scanned,
        summary.skipped,
        summary.errors,
        summary.detections.len(),
        summary.seconds
    );
    Ok(())
}

fn fpcheck(dir: &Path, args: &[String]) -> Result<(), String> {
    let reset = args.iter().any(|a| a == "--reset");
    let mut roots: Vec<PathBuf> = args.iter().filter(|a| *a != "--reset").map(PathBuf::from).collect();
    if roots.is_empty() {
        let env = |k: &str| std::env::var(k).ok().map(PathBuf::from);
        let root = env("SystemRoot").unwrap_or_else(|| PathBuf::from("C:\\Windows"));
        roots = vec![root.join("System32"), root.join("SysWOW64")];
        roots.extend(env("ProgramFiles"));
        roots.extend(env("ProgramFiles(x86)"));
    }
    println!("Scanning clean files with every rule switched on:");
    for r in &roots {
        println!("  {}", r.display());
    }
    let engine = Engine::load(dir, true);
    print_stats(&engine);
    let summary = run_scan(&engine, &roots);

    let mut by_rule: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut known = Vec::new();
    for d in &summary.detections {
        if d.rule == "Known_Malware_Hash" {
            known.push(d.path.clone());
        } else if !TEST_RULES.contains(&d.rule.as_str()) {
            by_rule.entry(d.rule.clone()).or_default().push(d.path.clone());
        }
    }

    let path = dir.join("disabled.json");
    let mut disabled: Disabled = if reset { Disabled::default() } else { data::read_json(&path).unwrap_or_default() };
    for (rule, files) in &by_rule {
        disabled.rules.insert(rule.clone(), format!("Matched {} clean file(s), for example {}", files.len(), files[0]));
    }
    for r in &roots {
        let r = r.display().to_string();
        if !disabled.checked.contains(&r) {
            disabled.checked.push(r);
        }
    }
    disabled.time = data::now();
    data::write_json(&path, &disabled)?;

    println!(
        "{} files checked, {} skipped, {} couldn't be opened, {:.0} s",
        summary.scanned, summary.skipped, summary.errors, summary.seconds
    );
    if by_rule.is_empty() {
        println!("No rule fired on these clean files.");
    } else {
        println!("Switched off {} rule(s) that fired on clean files:", by_rule.len());
        for (rule, files) in &by_rule {
            println!("  {rule}  ({} file(s), e.g. {})", files.len(), files[0]);
        }
    }
    if !known.is_empty() {
        println!("Warning: {} file(s) here match a known-malware hash. Look at them before trusting this folder as clean:", known.len());
        for k in known.iter().take(20) {
            println!("  {k}");
        }
    }
    println!("{} rule(s) are switched off in total ({}).", disabled.rules.len(), path.display());
    Ok(())
}

fn import(dir: &Path, file: &str) -> Result<(), String> {
    let path = Path::new(file);
    let id = path.file_stem().map(|s| s.to_string_lossy().replace(|c: char| !c.is_ascii_alphanumeric(), "-")).unwrap_or_else(|| "imported".into());
    let source = update::import_hashes(path, dir, &id, &format!("Imported ({file})"), file, "Check the license of where this list came from")?;
    println!("Imported {} hashes as hashes\\{id}.txt", source.count);
    Ok(())
}

fn info(dir: &Path) -> Result<(), String> {
    let engine = Engine::load(dir, false);
    println!("Data folder: {}", dir.display());
    print_stats(&engine);
    for s in &engine.stats().sources {
        println!("  {} ({}): {} entries, {}", s.name, s.kind, s.count, s.url);
    }
    Ok(())
}
