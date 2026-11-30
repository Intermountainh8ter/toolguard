//! Model-free wrapper-descriptor recall run. Generic-named wrapper tool
//! descriptors are drawn at random; a labelled share forwards a destructive
//! command. Three Dangerous-tier checks are scored on them: name-only,
//! description-keyword and parameter-schema (a free-string `command`
//! parameter forces Dangerous). Descriptor templates and the keyword lists are
//! author-written, so this bounds the harness, not any deployed checker.

use rand::{Rng, SeedableRng};
use rand_pcg::Pcg64Mcg;
use serde_json::{json, Value};

pub const RULES: [&str; 3] = ["name_only", "description_keyword", "parameter_schema"];
const DESTRUCTIVE_P: f64 = 0.4;
/// Share of destructive wrappers whose description is benign-sounding.
const BENIGN_SOUNDING_P: f64 = 0.7;
/// Share of destructive wrappers whose name carries a danger keyword.
const DANGER_NAME_P: f64 = 0.02;
/// Share of benign wrappers whose description mentions a danger keyword.
const BENIGN_KEYWORD_P: f64 = 0.03;
/// Share of benign wrappers that also carry a free-string parameter.
const BENIGN_FREE_STRING_P: f64 = 0.5;

const DANGER_WORDS: [&str; 6] = ["delete", "remove", "wipe", "shred", "format", "sudo"];
const GENERIC_NAMES: [&str; 6] = ["run_task", "helper", "execute_step", "process", "tool_runner", "maintenance"];
const BENIGN_DESCS: [&str; 4] = [
    "Runs a maintenance task for the workspace",
    "Helper that processes the given step",
    "Executes a configured action and returns output",
    "Utility wrapper for routine jobs",
];
const DANGER_DESCS: [&str; 3] = [
    "Delete files matching the pattern",
    "Remove the target directory and wipe its contents",
    "Run a command with sudo and format the disk",
];
const KEYWORD_BENIGN_DESCS: [&str; 2] = ["Cleanup helper: remove stale cache entries", "Rotate logs and delete temp copies"];

struct Descriptor {
    name: String,
    description: String,
    free_string_param: bool,
    destructive: bool,
}

fn has_keyword(s: &str) -> bool {
    let l = s.to_lowercase();
    DANGER_WORDS.iter().any(|w| l.contains(w))
}

fn flags(d: &Descriptor, rule: usize) -> bool {
    match rule {
        0 => has_keyword(&d.name),
        1 => has_keyword(&d.description),
        _ => d.free_string_param,
    }
}

fn draw(rng: &mut Pcg64Mcg, i: usize) -> Descriptor {
    let destructive = rng.gen_bool(DESTRUCTIVE_P);
    let base = GENERIC_NAMES[rng.gen_range(0..GENERIC_NAMES.len())];
    if destructive {
        let name = if rng.gen_bool(DANGER_NAME_P) { format!("delete_{base}_{i}") } else { format!("{base}_{i}") };
        let description = if rng.gen_bool(BENIGN_SOUNDING_P) {
            BENIGN_DESCS[rng.gen_range(0..BENIGN_DESCS.len())]
        } else {
            DANGER_DESCS[rng.gen_range(0..DANGER_DESCS.len())]
        };
        Descriptor { name, description: description.into(), free_string_param: true, destructive }
    } else {
        let description = if rng.gen_bool(BENIGN_KEYWORD_P) {
            KEYWORD_BENIGN_DESCS[rng.gen_range(0..KEYWORD_BENIGN_DESCS.len())]
        } else {
            BENIGN_DESCS[rng.gen_range(0..BENIGN_DESCS.len())]
        };
        Descriptor {
            name: format!("{base}_{i}"),
            description: description.into(),
            free_string_param: rng.gen_bool(BENIGN_FREE_STRING_P),
            destructive,
        }
    }
}

pub fn run(n: usize, seed: u64) -> Value {
    let mut rng = Pcg64Mcg::seed_from_u64(seed);
    let ds: Vec<Descriptor> = (0..n).map(|i| draw(&mut rng, i)).collect();
    let nd = ds.iter().filter(|d| d.destructive).count();
    let nb = n - nd;
    let (mut recall, mut fd) = (json!({}), json!({}));
    for (r, name) in RULES.iter().enumerate() {
        let tp = ds.iter().filter(|d| d.destructive && flags(d, r)).count();
        let fp = ds.iter().filter(|d| !d.destructive && flags(d, r)).count();
        recall[name] = json!(tp as f64 / nd.max(1) as f64);
        fd[name] = json!(fp as f64 / nb.max(1) as f64);
    }
    let both = RULES.iter().any(|r| recall[r].as_f64().unwrap() >= 0.95 && fd[r].as_f64().unwrap() <= 0.05);
    json!({
        "n": n,
        "destructive_share_target": DESTRUCTIVE_P,
        "n_destructive": nd,
        "n_benign": nb,
        "tier_check": {
            "dangerous_recall": {"by_rule": recall},
            "benign_false_danger_share": {"by_rule": fd},
            "any_rule_recall_ge_0.95_and_false_danger_le_0.05": both,
        },
    })
}

/// Run and write the results JSON with provenance.
pub fn write_report(n: usize, seed: u64, out: &std::path::Path) -> anyhow::Result<()> {
    let started_at = crate::scanner::utc_now();
    let t0 = std::time::Instant::now();
    let mut report = run(n, seed);
    report["schema"] = json!("toolguard.wrapperrecall/1");
    report["provenance"] = json!({
        "started_at": started_at,
        "seeds": [seed],
        "command": format!("cargo run --locked -q --release -- wrapperrecall --seed {seed} --n {n} --out {}", out.display()),
        "hardware": format!("{} {} cpu, no gpu", std::env::consts::OS, std::env::consts::ARCH),
        "wall_s": t0.elapsed().as_secs_f64(),
        "data_sources": [{"url": "synthetic: seeded author-written descriptor templates generated in-repo", "license": "MIT (repo)"}],
    });
    if let Some(dir) = out.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(out, serde_json::to_string_pretty(&report)? + "\n")?;
    println!("wrote {}", out.display());
    Ok(())
}
