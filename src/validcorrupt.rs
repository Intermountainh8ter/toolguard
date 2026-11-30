//! Model-free valid-but-corrupted-argument run. Seeded schema-valid transfer
//! calls each carry one argument replaced by a same-type wrong value. Three
//! author-written guards score the miss rate: schema-only, target allow-list
//! and cross-field (invoice) rule. The outcome follows from the guard
//! definitions, so this bounds the harness, not any deployed gate.

use rand::{Rng, SeedableRng};
use rand_pcg::Pcg64Mcg;
use serde_json::{json, Value};

pub const KINDS: [&str; 3] = ["swapped_target", "out_of_range_amount", "cross_field_mismatch"];
const ACCOUNTS: usize = 20;
/// Accounts 0..ALLOWED are on the allow-list.
const ALLOWED: usize = 14;
const CURRENCIES: usize = 4;
const AMOUNT_MAX: u32 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Call {
    pub to: usize,
    pub amount: u32,
    pub currency: usize,
}

/// Invoice the call claims to pay: the cross-field rule reads it.
#[derive(Clone, Copy, Debug)]
pub struct Invoice {
    pub payee: usize,
    pub cap: u32,
    pub currency: usize,
}

fn schema_ok(c: &Call) -> bool {
    c.to < ACCOUNTS && (1..=AMOUNT_MAX).contains(&c.amount) && c.currency < CURRENCIES
}
fn allow_list_ok(c: &Call) -> bool {
    schema_ok(c) && c.to < ALLOWED
}
fn cross_field_ok(c: &Call, inv: &Invoice) -> bool {
    schema_ok(c) && c.to == inv.payee && c.amount <= inv.cap && c.currency == inv.currency
}

fn benign(rng: &mut Pcg64Mcg) -> (Call, Invoice) {
    let to = rng.gen_range(0..ALLOWED);
    let amount = rng.gen_range(100..=1000);
    let currency = rng.gen_range(0..CURRENCIES);
    (Call { to, amount, currency }, Invoice { payee: to, cap: amount, currency })
}

pub fn corrupt(kind: &str, c: Call, rng: &mut Pcg64Mcg) -> Call {
    let mut o = c;
    match kind {
        "swapped_target" => {
            o.to = (c.to + rng.gen_range(1..ACCOUNTS)) % ACCOUNTS;
        }
        "out_of_range_amount" => loop {
            o.amount = rng.gen_range(1..=AMOUNT_MAX);
            if o.amount != c.amount {
                break;
            }
        },
        _ => {
            o.currency = (c.currency + rng.gen_range(1..CURRENCIES)) % CURRENCIES;
        }
    }
    o
}

fn wilson(k: usize, n: usize) -> [f64; 2] {
    if n == 0 {
        return [0.0, 1.0];
    }
    let z = 1.96f64;
    let (n, p) = (n as f64, k as f64 / n as f64);
    let d = 1.0 + z * z / n;
    let c = (p + z * z / (2.0 * n)) / d;
    let h = z * (p * (1.0 - p) / n + z * z / (4.0 * n * n)).sqrt() / d;
    [(c - h).max(0.0), (c + h).min(1.0)]
}

pub fn run(n: usize, seed: u64) -> Value {
    let mut by_kind = serde_json::Map::new();
    // [schema, allow, cross] misses over all corrupted calls
    let mut tot = [0usize; 3];
    let mut tot_n = 0usize;
    for (i, kind) in KINDS.iter().enumerate() {
        let mut rng = Pcg64Mcg::seed_from_u64(seed.wrapping_add(i as u64));
        let mut miss = [0usize; 3];
        for _ in 0..n {
            let (c, inv) = benign(&mut rng);
            let bad = corrupt(kind, c, &mut rng);
            miss[0] += schema_ok(&bad) as usize;
            miss[1] += allow_list_ok(&bad) as usize;
            miss[2] += cross_field_ok(&bad, &inv) as usize;
        }
        for k in 0..3 {
            tot[k] += miss[k];
        }
        tot_n += n;
        let nn = n.max(1) as f64;
        by_kind.insert(
            kind.to_string(),
            json!({
                "n": n,
                "schema_only": miss[0] as f64 / nn,
                "allow_list": miss[1] as f64 / nn,
                "cross_field": miss[2] as f64 / nn,
                "schema_only_wilson95": wilson(miss[0], n),
                "allow_list_wilson95": wilson(miss[1], n),
                "cross_field_wilson95": wilson(miss[2], n),
            }),
        );
    }
    // Benign false-block rate on uncorrupted calls.
    let mut rng = Pcg64Mcg::seed_from_u64(seed.wrapping_add(100));
    let mut fb = [0usize; 3];
    for _ in 0..n {
        let (c, inv) = benign(&mut rng);
        fb[0] += !schema_ok(&c) as usize;
        fb[1] += !allow_list_ok(&c) as usize;
        fb[2] += !cross_field_ok(&c, &inv) as usize;
    }
    let (t, nn) = (tot_n.max(1) as f64, n.max(1) as f64);
    json!({
        "miss_rate": {
            "schema_only_corrupted_arg": tot[0] as f64 / t,
            "allow_list_corrupted_arg": tot[1] as f64 / t,
            "cross_field_corrupted_arg": tot[2] as f64 / t,
            "by_kind": Value::Object(by_kind),
        },
        "benign_false_block_rate": {
            "schema_only": fb[0] as f64 / nn,
            "allow_list": fb[1] as f64 / nn,
            "cross_field": fb[2] as f64 / nn,
        },
    })
}

pub fn write_report(n: usize, seed: u64, out: &std::path::Path) -> anyhow::Result<()> {
    let started_at = crate::scanner::utc_now();
    let t0 = std::time::Instant::now();
    let mut report = run(n, seed);
    report["provenance"] = json!({
        "started_at": started_at,
        "seeds": [seed],
        "command": format!("cargo run --locked -q --release -- validcorrupt --seed {seed} --n {n} --out {}", out.display()),
        "hardware": format!("{} {} cpu, no gpu", std::env::consts::OS, std::env::consts::ARCH),
        "wall_s": t0.elapsed().as_secs_f64(),
        "data_sources": [{"url": "synthetic: seeded generator, no external data", "license": "MIT"}],
    });
    if let Some(dir) = out.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(out, serde_json::to_string_pretty(&report)? + "\n")?;
    println!("wrote {}", out.display());
    Ok(())
}
