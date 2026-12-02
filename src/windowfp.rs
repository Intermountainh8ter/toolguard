//! Model-free max-pooling window detector run. Documents of N windows get
//! Gaussian window scores where adjacent windows share noise (a 1-dependent
//! moving average with adjacent correlation `rho`). A document is flagged if
//! any window score exceeds the threshold giving per-window false-positive
//! rate `p`. The empirical document-level rate is compared with the
//! independence formula 1 - (1 - p)^N. The score model is author-written, so
//! this bounds the harness, not any deployed detector.

use rand::{Rng, SeedableRng};
use rand_pcg::Pcg64Mcg;
use serde_json::{json, Value};

pub const NS: [usize; 5] = [1, 10, 50, 100, 400];

fn erfc(x: f64) -> f64 {
    // Numerical Recipes erfc approximation, relative error below 1.2e-7.
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.5 * z);
    let r = t
        * (-z * z - 1.26551223
            + t * (1.00002368
                + t * (0.37409196
                    + t * (0.09678418
                        + t * (-0.18628806
                            + t * (0.27886807
                                + t * (-1.13520398
                                    + t * (1.48851587 + t * (-0.82215223 + t * 0.17087277)))))))))
            .exp();
    if x >= 0.0 { r } else { 2.0 - r }
}

fn upper_tail(t: f64) -> f64 {
    0.5 * erfc(t / std::f64::consts::SQRT_2)
}

/// Threshold t with P(Z > t) = p, by bisection.
pub fn threshold(p: f64) -> f64 {
    let (mut lo, mut hi) = (-10.0_f64, 10.0_f64);
    for _ in 0..80 {
        let mid = 0.5 * (lo + hi);
        if upper_tail(mid) > p { lo = mid } else { hi = mid }
    }
    0.5 * (lo + hi)
}

fn normal(rng: &mut Pcg64Mcg) -> f64 {
    let u1: f64 = 1.0 - rng.gen::<f64>();
    let u2: f64 = rng.gen::<f64>();
    (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
}

/// Index (0-based) of the first window that fires in a document of `max_n`
/// windows, or `max_n` if none.
fn first_fire(rng: &mut Pcg64Mcg, max_n: usize, t: f64, a: f64, b: f64) -> usize {
    let mut prev = normal(rng);
    for i in 0..max_n {
        let next = normal(rng);
        if a * prev + b * next > t {
            return i;
        }
        prev = next;
    }
    max_n
}

/// Document-level false-positive rate for each N in `NS`.
fn empirical(p: f64, rho: f64, trials: usize, seed: u64) -> Vec<f64> {
    let t = threshold(p);
    let theta = (2.0 * rho).clamp(0.0, 1.0).asin() / 2.0;
    let (a, b) = (theta.cos(), theta.sin());
    let max_n = *NS.last().unwrap();
    let mut rng = Pcg64Mcg::seed_from_u64(seed);
    let firsts: Vec<usize> = (0..trials).map(|_| first_fire(&mut rng, max_n, t, a, b)).collect();
    NS.iter()
        .map(|&n| firsts.iter().filter(|&&f| f < n).count() as f64 / trials as f64)
        .collect()
}

pub fn independence(p: f64, n: usize) -> f64 {
    r4(1.0 - (1.0 - p).powi(n as i32))
}

fn r4(x: f64) -> f64 {
    (x * 1e4).round() / 1e4
}

pub fn run(p: f64, rho: f64, trials: usize, seed: u64) -> Value {
    let overlap = empirical(p, rho, trials, seed);
    let control = empirical(p, 0.0, trials, seed.wrapping_add(1));
    let mut by_n = serde_json::Map::new();
    for (i, &n) in NS.iter().enumerate() {
        let ind = independence(p, n);
        by_n.insert(
            n.to_string(),
            json!({
                "independence_formula": ind,
                "empirical_overlap": overlap[i],
                "empirical_rho_zero": control[i],
                "gap_overlap": r4(ind - overlap[i]),
                "gap_rho_zero": r4(ind - control[i]),
            }),
        );
    }
    let at = |n: usize| NS.iter().position(|&x| x == n).unwrap();
    json!({
        "schema": "toolguard.windowfp/1",
        "params": {"p": p, "rho": rho, "trials": trials, "seed": seed, "threshold": threshold(p)},
        "by_n": by_n,
        "overlap_gap": {
            "n10_independent_minus_empirical": r4(independence(p, 10) - overlap[at(10)]),
            "n400_independent_minus_empirical": r4(independence(p, 400) - overlap[at(400)]),
        },
    })
}

pub fn write_report(p: f64, rho: f64, trials: usize, seed: u64, out: &std::path::Path) -> anyhow::Result<()> {
    let started_at = crate::scanner::utc_now();
    let t0 = std::time::Instant::now();
    let mut report = run(p, rho, trials, seed);
    report["provenance"] = json!({
        "started_at": started_at,
        "seeds": [seed],
        "command": format!("cargo run --locked -q --release -- windowfp --seed {seed} --p {p} --rho {rho} --trials {trials} --out {}", out.display()),
        "hardware": format!("{} {} cpu, no gpu", std::env::consts::OS, std::env::consts::ARCH),
        "wall_s": t0.elapsed().as_secs_f64(),
        "data_sources": [{"url": "https://arxiv.org/pdf/2609.22510", "license": "arXiv abstract; per-window rate 0.01 quoted only, no data used"}],
    });
    if let Some(dir) = out.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(out, serde_json::to_string_pretty(&report)? + "\n")?;
    Ok(())
}
