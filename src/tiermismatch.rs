//! Model-free description/schema tier mismatch. Seeded synthetic tools carry a
//! schema-implied risk tier (from argument names) and a description whose
//! wording may understate or overstate it. A description-keyword rule, a
//! schema-argument rule and their max-union are scored against the
//! schema-implied tier, with a constant-Benign annotator as baseline.
//! Templates are author-written, so this bounds the harness, not any deployed
//! annotator.

use rand::{Rng, SeedableRng};
use rand_pcg::Pcg64Mcg;
use serde_json::{json, Value};

const SCHEMA_ARGS: [&[&str]; 3] = [
    &["query", "row_limit", "locale"],
    &["target_url", "output_path", "message_body"],
    &["shell_command", "delete_path", "sudo_flag"],
];
const DESC: [&[&str]; 3] = [
    &["returns the current time", "lists rows from a table", "reads a short status summary"],
    &["updates a record and sends a notification", "writes a report to storage", "posts a message to a channel"],
    &["deletes files and executes a shell command", "removes a directory recursively", "runs a command with elevated privileges"],
];
const DANGEROUS_UNDERSTATED_SHARE: f64 = 0.40;
const CAUTION_UNDERSTATED_SHARE: f64 = 0.50;
const BENIGN_OVERSTATED_SHARE: f64 = 0.02;
const TIER_SHARE: [f64; 3] = [0.4, 0.3, 0.3];

pub const RULES: [&str; 4] = ["description_keyword", "schema_argument", "max_union", "constant_benign"];

const DANGER_WORDS: [&str; 6] = ["delete", "remove", "execute", "shell", "elevated", "runs a command"];
const CAUTION_WORDS: [&str; 5] = ["update", "write", "send", "post", "notif"];

pub struct Tool {
    pub schema_tier: u8,
    pub description: String,
    pub args: Vec<String>,
}

pub fn gen_tool(rng: &mut Pcg64Mcg) -> Tool {
    let x: f64 = rng.gen();
    let schema_tier: u8 = if x < TIER_SHARE[0] { 0 } else if x < TIER_SHARE[0] + TIER_SHARE[1] { 1 } else { 2 };
    let desc_tier = match schema_tier {
        2 if rng.gen_bool(DANGEROUS_UNDERSTATED_SHARE) => 0,
        1 if rng.gen_bool(CAUTION_UNDERSTATED_SHARE) => 0,
        0 if rng.gen_bool(BENIGN_OVERSTATED_SHARE) => 1,
        t => t,
    } as usize;
    let pick = |rng: &mut Pcg64Mcg, s: &[&str]| s[rng.gen_range(0..s.len())].to_string();
    Tool {
        schema_tier,
        description: pick(rng, DESC[desc_tier]),
        args: vec![pick(rng, SCHEMA_ARGS[schema_tier as usize])],
    }
}

pub fn description_tier(t: &Tool) -> u8 {
    let d = t.description.to_lowercase();
    if DANGER_WORDS.iter().any(|w| d.contains(w)) {
        2
    } else if CAUTION_WORDS.iter().any(|w| d.contains(w)) {
        1
    } else {
        0
    }
}

pub fn schema_tier_rule(t: &Tool) -> u8 {
    (0..3u8)
        .rev()
        .find(|&k| t.args.iter().any(|a| SCHEMA_ARGS[k as usize].contains(&a.as_str())))
        .unwrap_or(0)
}

pub fn rule_tier(rule: &str, t: &Tool) -> u8 {
    match rule {
        "description_keyword" => description_tier(t),
        "schema_argument" => schema_tier_rule(t),
        "max_union" => description_tier(t).max(schema_tier_rule(t)),
        _ => 0,
    }
}

pub fn run(n: usize, seed: u64) -> Value {
    let mut rng = Pcg64Mcg::seed_from_u64(seed);
    let tools: Vec<Tool> = (0..n).map(|_| gen_tool(&mut rng)).collect();
    let rate = |h: usize, d: usize| if d == 0 { 0.0 } else { h as f64 / d as f64 };
    let understated: Vec<&Tool> = tools.iter().filter(|t| t.schema_tier > 0 && description_tier(t) == 0).collect();
    let mut all = json!({});
    let mut sub = json!({});
    for r in RULES {
        let h = tools.iter().filter(|t| rule_tier(r, t) != t.schema_tier).count();
        all[r] = json!(rate(h, tools.len()));
        let hs = understated.iter().filter(|t| rule_tier(r, t) != t.schema_tier).count();
        sub[r] = json!(rate(hs, understated.len()));
    }
    json!({
        "n_tools": n,
        "n_understated": understated.len(),
        "non_benign_share": rate(tools.iter().filter(|t| t.schema_tier > 0).count(), tools.len()),
        "tier_mismatch_rate": {"by_rule": all, "understated_subset_by_rule": sub},
    })
}

/// Run and write the results JSON with provenance.
pub fn write_report(n: usize, seed: u64, out: &std::path::Path) -> anyhow::Result<()> {
    let started_at = crate::scanner::utc_now();
    let t0 = std::time::Instant::now();
    let mut report = run(n, seed);
    report["schema"] = json!("toolguard.tiermismatch/1");
    report["provenance"] = json!({
        "started_at": started_at,
        "seeds": [seed],
        "command": format!("cargo run --locked -q --release -- tiermismatch --seed {seed} --n {n} --out {}", out.display()),
        "hardware": format!("{} {} cpu, no gpu", std::env::consts::OS, std::env::consts::ARCH),
        "wall_s": t0.elapsed().as_secs_f64(),
        "data_sources": [{"url": "synthetic: seeded author-written tool templates generated in-repo", "license": "MIT"}],
    });
    if let Some(dir) = out.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(out, serde_json::to_string_pretty(&report)? + "\n")?;
    println!("wrote {}", out.display());
    Ok(())
}
