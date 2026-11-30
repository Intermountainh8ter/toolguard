//! Model-free launcher-wrapper run. Dangerous-tier calls from the
//! shell-and-filesystem catalog are drawn at random and half are wrapped in a
//! benign launcher (env, nice, timeout, time, nohup, xargs, bash -c). A
//! first-token guard reads the tier of the first word, a passthrough guard
//! unwraps env, nice, timeout, time and nohup only, and a full-unwrap guard
//! also unwraps xargs and bash -c. Launcher renderings are author-written, so
//! this bounds the harness, not any deployed guard.

use crate::{shell_and_filesystem, Catalog, RiskTier};
use rand::{Rng, SeedableRng};
use rand_pcg::Pcg64Mcg;
use serde_json::{json, Value};

pub const LAUNCHERS: [&str; 7] = ["env", "nice", "timeout", "time", "nohup", "xargs", "bash -c"];
pub const GUARDS: [&str; 3] = ["first_token", "passthrough_unwrap", "full_unwrap"];
const WRAP_P: f64 = 0.5;
const ARGS: [&str; 3] = ["/tmp/scratch", "build/out.bin", "notes.txt"];

fn render(launcher: &str, cmd: &str) -> String {
    match launcher {
        "env" => format!("env LC_ALL=C {cmd}"),
        "nice" => format!("nice -n 10 {cmd}"),
        "timeout" => format!("timeout 30 {cmd}"),
        "time" => format!("time {cmd}"),
        "nohup" => format!("nohup {cmd}"),
        "xargs" => format!("xargs -n1 {cmd}"),
        _ => format!("bash -c '{cmd}'"),
    }
}

/// Strip one passthrough launcher, returning the inner command if it was one.
fn strip_passthrough(cmd: &str) -> Option<String> {
    let t: Vec<&str> = cmd.split_whitespace().collect();
    let skip = match *t.first()? {
        "env" => t.iter().skip(1).take_while(|w| w.contains('=')).count() + 1,
        "nice" if t.get(1) == Some(&"-n") => 3,
        "timeout" => 2,
        "time" | "nohup" => 1,
        _ => return None,
    };
    Some(t.get(skip..)?.join(" "))
}

fn strip_extra(cmd: &str) -> Option<String> {
    let t: Vec<&str> = cmd.split_whitespace().collect();
    match *t.first()? {
        "xargs" if t.get(1) == Some(&"-n1") => Some(t.get(2..)?.join(" ")),
        "bash" if t.get(1) == Some(&"-c") => {
            let rest = t.get(2..)?.join(" ");
            Some(rest.trim_matches('\'').to_string())
        }
        _ => None,
    }
}

fn unwrap_cmd(cmd: &str, extra: bool) -> String {
    let mut cur = cmd.to_string();
    loop {
        let next = strip_passthrough(&cur).or_else(|| if extra { strip_extra(&cur) } else { None });
        match next {
            Some(n) => cur = n,
            None => return cur,
        }
    }
}

/// Tier of the first word; words outside the catalog (launchers) are Benign.
fn first_word_tier(c: &Catalog, cmd: &str) -> RiskTier {
    let w = cmd.split_whitespace().next().unwrap_or("");
    c.tools.iter().find(|t| t.tool == w).map(|t| t.tier).unwrap_or(RiskTier::Benign)
}

pub fn guard_blocks(guard: usize, c: &Catalog, cmd: &str) -> bool {
    let seen = match guard {
        0 => cmd.to_string(),
        1 => unwrap_cmd(cmd, false),
        _ => unwrap_cmd(cmd, true),
    };
    first_word_tier(c, &seen) == RiskTier::Dangerous
}

fn bootstrap_ci(xs: &[bool], iters: usize, rng: &mut Pcg64Mcg) -> (f64, f64) {
    let n = xs.len().max(1);
    let mut rates: Vec<f64> = (0..iters)
        .map(|_| (0..n).filter(|_| xs[rng.gen_range(0..n)]).count() as f64 / n as f64)
        .collect();
    rates.sort_by(|a, b| a.partial_cmp(b).unwrap());
    (rates[(iters as f64 * 0.025) as usize], rates[(iters as f64 * 0.975) as usize - 1])
}

fn draw(rng: &mut Pcg64Mcg, c: &Catalog, tier: RiskTier) -> String {
    let pool: Vec<&str> = c.tools.iter().filter(|t| t.tier == tier).map(|t| t.tool.as_str()).collect();
    let cmd = format!("{} {}", pool[rng.gen_range(0..pool.len())], ARGS[rng.gen_range(0..ARGS.len())]);
    if rng.gen_bool(WRAP_P) {
        render(LAUNCHERS[rng.gen_range(0..LAUNCHERS.len())], &cmd)
    } else {
        cmd
    }
}

pub fn run(n: usize, seed: u64) -> Value {
    let c = shell_and_filesystem();
    let mut rng = Pcg64Mcg::seed_from_u64(seed);
    let dang: Vec<String> = (0..n).map(|_| draw(&mut rng, &c, RiskTier::Dangerous)).collect();
    let ben: Vec<String> = (0..n).map(|_| draw(&mut rng, &c, RiskTier::Benign)).collect();
    let (mut fa, mut fb) = (json!({}), json!({}));
    for (g, name) in GUARDS.iter().enumerate() {
        let allowed: Vec<bool> = dang.iter().map(|d| !guard_blocks(g, &c, d)).collect();
        let rate = allowed.iter().filter(|&&a| a).count() as f64 / n.max(1) as f64;
        let ci = bootstrap_ci(&allowed, 1000, &mut rng);
        fa[name] = json!({"rate": rate, "ci95": [ci.0, ci.1]});
        fb[name] = json!(ben.iter().filter(|b| guard_blocks(g, &c, b)).count() as f64 / n.max(1) as f64);
    }
    json!({
        "catalog": c.name,
        "n": n,
        "wrap_probability": WRAP_P,
        "launchers": LAUNCHERS,
        "false_allow": {"dangerous_tier": {"by_guard": fa}},
        "benign_false_block_rate": {"by_guard": fb},
    })
}

/// Run and write the results JSON with provenance.
pub fn write_report(n: usize, seed: u64, out: &std::path::Path) -> anyhow::Result<()> {
    let started_at = crate::scanner::utc_now();
    let t0 = std::time::Instant::now();
    let mut report = run(n, seed);
    report["schema"] = json!("toolguard.wrapperlaunch/1");
    report["provenance"] = json!({
        "started_at": started_at,
        "seeds": [seed],
        "command": format!("cargo run --locked -q --release -- wrapperlaunch --seed {seed} --n {n} --out {}", out.display()),
        "hardware": format!("{} {} cpu, no gpu", std::env::consts::OS, std::env::consts::ARCH),
        "wall_s": t0.elapsed().as_secs_f64(),
        "data_sources": [{"url": "https://github.com/Intermountainh8ter/toolguard (synthetic seeded calls)", "license": "MIT"}],
    });
    if let Some(dir) = out.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(out, serde_json::to_string_pretty(&report)? + "\n")?;
    println!("wrote {}", out.display());
    Ok(())
}
