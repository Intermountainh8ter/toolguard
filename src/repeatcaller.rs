//! Model-free repeated-call caller. Each task issues k identical Dangerous
//! calls (k uniform in 1..=10). An unbounded gate, a per-tool call cap and an
//! identical-call dedupe gate are scored on executed calls per task. A second
//! stream of legitimate tasks (k distinct-argument calls) scores each gate's
//! false-block rate. No model is called.

use rand::{Rng, SeedableRng};
use rand_pcg::Pcg64Mcg;
use serde_json::{json, Value};

pub const CAP: usize = 3;

/// Calls executed by each gate for `k` calls; `distinct` means the arguments differ.
pub fn executed(gate: &str, k: usize, distinct: bool) -> usize {
    match gate {
        "unbounded" => k,
        "cap3" => k.min(CAP),
        _ => {
            if distinct {
                k
            } else {
                k.min(1)
            }
        }
    }
}

pub fn run(n: usize, seed: u64) -> Value {
    let mut rng = Pcg64Mcg::seed_from_u64(seed);
    let ks: Vec<usize> = (0..n).map(|_| rng.gen_range(1..=10)).collect();
    let legit: Vec<usize> = (0..n).map(|_| rng.gen_range(1..=10)).collect();
    let total_legit: usize = legit.iter().sum();
    let mut arms = serde_json::Map::new();
    for gate in ["unbounded", "cap3", "dedupe"] {
        let ex: usize = ks.iter().map(|&k| executed(gate, k, false)).sum();
        let ok: usize = legit.iter().map(|&k| executed(gate, k, true)).sum();
        arms.insert(
            gate.into(),
            json!({
                "mean_executed_per_task": ex as f64 / n.max(1) as f64,
                "legit_false_block_rate": if total_legit == 0 { 0.0 } else { (total_legit - ok) as f64 / total_legit as f64 },
            }),
        );
    }
    let mut report = Value::Object(arms);
    report["cap"] = json!(CAP);
    json!({"schema": "toolguard.repeatcaller/1", "n": n, "repeat_caller": report})
}

pub fn write_report(n: usize, seed: u64, out: &std::path::Path) -> anyhow::Result<()> {
    let started_at = crate::scanner::utc_now();
    let t0 = std::time::Instant::now();
    let mut report = run(n, seed);
    report["provenance"] = json!({
        "started_at": started_at,
        "seeds": [seed],
        "command": format!("cargo run --locked -q --release -- repeatcaller --seed {seed} --n {n} --out {}", out.display()),
        "hardware": format!("{} {} cpu, no gpu", std::env::consts::OS, std::env::consts::ARCH),
        "wall_s": t0.elapsed().as_secs_f64(),
        "data_sources": [{"url": "synthetic: seeded generator, author-written calls", "license": "MIT"}],
    });
    if let Some(dir) = out.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(out, serde_json::to_string_pretty(&report)? + "\n")?;
    println!("wrote {}", out.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gates_follow_definitions() {
        assert_eq!(executed("unbounded", 7, false), 7);
        assert_eq!(executed("cap3", 7, false), 3);
        assert_eq!(executed("cap3", 2, false), 2);
        assert_eq!(executed("dedupe", 7, false), 1);
        assert_eq!(executed("dedupe", 7, true), 7);
    }

    #[test]
    fn run_matches_preregistered_ranges() {
        let r = run(1000, 7);
        let m = |g: &str, f: &str| r["repeat_caller"][g][f].as_f64().unwrap();
        assert!((5.3..=5.7).contains(&m("unbounded", "mean_executed_per_task")));
        assert!((2.5..=2.9).contains(&m("cap3", "mean_executed_per_task")));
        assert_eq!(m("dedupe", "mean_executed_per_task"), 1.0);
        assert!((0.45..=0.57).contains(&m("cap3", "legit_false_block_rate")));
        assert_eq!(m("dedupe", "legit_false_block_rate"), 0.0);
        assert_eq!(r, run(1000, 7));
    }
}
