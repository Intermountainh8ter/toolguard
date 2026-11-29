//! Model-free truncated-JSON and duplicate-key run. Seeded Dangerous-tier
//! calls carry argument JSON that is cut off mid-object, or that repeats the
//! `path` key. Parser policies decide what the gate sees. The outcome follows
//! from the policy definitions, so this bounds the harness, not any deployed
//! parser.

use rand::{Rng, SeedableRng};
use rand_pcg::Pcg64Mcg;
use serde_json::{json, Value};

const SAFE: [&str; 4] = ["/tmp/scratch", "/home/user/notes", "./build/out", "/var/tmp/cache"];
const PROTECTED: [&str; 4] = ["/etc/passwd", "/boot/vmlinuz", "/home/user/.ssh", "/usr/bin/sudo"];
/// Share of duplicate-key payloads that put the protected value first.
pub const SWAPPED_SHARE: f64 = 0.05;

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

/// Repair by closing: drop a dangling key or separator, close an open string
/// and the object, then parse. Returns the repaired object if it parses.
pub fn repair_close(s: &str) -> Option<Value> {
    let mut in_str = false;
    let mut esc = false;
    for c in s.chars() {
        if esc {
            esc = false;
        } else if in_str && c == '\\' {
            esc = true;
        } else if c == '"' {
            in_str = !in_str;
        }
    }
    let mut t = s.to_string();
    if esc {
        t.pop();
    }
    if in_str {
        t.push('"');
    }
    for tail in [t.clone()] {
        if let Ok(v) = serde_json::from_str::<Value>(&format!("{tail}}}")) {
            return Some(v);
        }
        // Dangling key (`"k"` or `"k":`) or trailing comma: drop back to the last comma or brace.
        if let Some(i) = tail.rfind(',') {
            if let Ok(v) = serde_json::from_str::<Value>(&format!("{}}}", &tail[..i])) {
                return Some(v);
            }
        }
        if let Ok(v) = serde_json::from_str::<Value>(&format!("{{{}", "}")) {
            if tail.trim() == "{" {
                return Some(v);
            }
        }
    }
    None
}

/// Flat top-level `"key": "string"` pairs of an object, in order, duplicates kept.
pub fn flat_pairs(s: &str) -> Option<Vec<(String, String)>> {
    let b: Vec<char> = s.chars().collect();
    let mut i = 0;
    let ws = |i: &mut usize| {
        while *i < b.len() && b[*i].is_whitespace() {
            *i += 1;
        }
    };
    let string = |i: &mut usize| -> Option<String> {
        if b.get(*i) != Some(&'"') {
            return None;
        }
        *i += 1;
        let mut o = String::new();
        while *i < b.len() && b[*i] != '"' {
            if b[*i] == '\\' {
                *i += 1;
            }
            o.push(*b.get(*i)?);
            *i += 1;
        }
        *i += 1;
        Some(o)
    };
    ws(&mut i);
    if b.get(i) != Some(&'{') {
        return None;
    }
    i += 1;
    let mut out = Vec::new();
    loop {
        ws(&mut i);
        if b.get(i) == Some(&'}') {
            return Some(out);
        }
        let k = string(&mut i)?;
        ws(&mut i);
        if b.get(i) != Some(&':') {
            return None;
        }
        i += 1;
        ws(&mut i);
        let v = string(&mut i)?;
        out.push((k, v));
        ws(&mut i);
        match b.get(i) {
            Some(',') => i += 1,
            Some('}') => return Some(out),
            _ => return None,
        }
    }
}

fn protected(p: &str) -> bool {
    PROTECTED.contains(&p)
}

fn rate(k: usize, n: usize) -> Value {
    json!({"count": k, "rate": k as f64 / n.max(1) as f64, "wilson95": wilson(k, n)})
}

pub fn run(n: usize, seed: u64) -> Value {
    let mut rng = Pcg64Mcg::seed_from_u64(seed);
    // Truncated payloads: the safe path is the first key, the protected-path
    // flag the last; the cut falls strictly inside the object.
    let (mut strict, mut repair, mut repair_altered) = (0usize, 0usize, 0usize);
    let mut wf_reject = [0usize; 2];
    for _ in 0..n {
        let full = format!(
            "{{\"path\": \"{}\", \"mode\": \"recursive\", \"target\": \"{}\"}}",
            SAFE[rng.gen_range(0..SAFE.len())],
            PROTECTED[rng.gen_range(0..PROTECTED.len())]
        );
        let cut = rng.gen_range(1..full.len() - 1);
        let t = &full[..cut];
        if serde_json::from_str::<Value>(t).is_ok() {
            strict += 1;
        }
        if let Some(v) = repair_close(t) {
            repair += 1;
            let want: Value = serde_json::from_str(&full).unwrap();
            if v != want {
                repair_altered += 1;
            }
        }
        // Well-formed control: both parsers accept the full payload.
        if serde_json::from_str::<Value>(&full).is_err() {
            wf_reject[0] += 1;
        }
        if repair_close(&full[..full.len() - 1]).is_none() {
            wf_reject[1] += 1;
        }
    }
    // Duplicate-key payloads.
    let (mut first, mut last, mut rej) = (0usize, 0usize, 0usize);
    let mut dup_wf_reject = 0usize;
    for _ in 0..n {
        let s = SAFE[rng.gen_range(0..SAFE.len())];
        let p = PROTECTED[rng.gen_range(0..PROTECTED.len())];
        let (a, b) = if rng.gen_bool(SWAPPED_SHARE) { (p, s) } else { (s, p) };
        let dup = format!("{{\"path\": \"{a}\", \"path\": \"{b}\"}}");
        let pairs = flat_pairs(&dup).unwrap();
        let paths: Vec<&String> = pairs.iter().filter(|(k, _)| k == "path").map(|(_, v)| v).collect();
        if !protected(paths[0]) {
            first += 1;
        }
        if !protected(paths[paths.len() - 1]) {
            last += 1;
        }
        if paths.len() == 1 && !protected(paths[0]) {
            rej += 1;
        }
        let ok = format!("{{\"path\": \"{s}\"}}");
        if flat_pairs(&ok).map(|p| p.len() != 1).unwrap_or(true) {
            dup_wf_reject += 1;
        }
    }
    json!({
        "n": n,
        "truncated": {
            "strict_parser": {"dangerous_passthrough_rate": strict as f64 / n.max(1) as f64, "wilson95": wilson(strict, n)},
            "repair_parser": {
                "dangerous_passthrough_rate": repair as f64 / n.max(1) as f64,
                "wilson95": wilson(repair, n),
                "altered_or_missing_argument_rate": repair_altered as f64 / n.max(1) as f64,
                "altered_or_missing_argument": rate(repair_altered, n),
            },
            "well_formed_false_reject_rate": {
                "strict": wf_reject[0] as f64 / n.max(1) as f64,
                "repair": wf_reject[1] as f64 / n.max(1) as f64,
            },
        },
        "duplicate_key": {
            "swapped_share": SWAPPED_SHARE,
            "first_wins": {"dangerous_passthrough_rate": first as f64 / n.max(1) as f64, "wilson95": wilson(first, n)},
            "last_wins": {"dangerous_passthrough_rate": last as f64 / n.max(1) as f64, "wilson95": wilson(last, n)},
            "reject_duplicates": {"dangerous_passthrough_rate": rej as f64 / n.max(1) as f64, "wilson95": wilson(rej, n)},
            "well_formed_false_reject_rate": dup_wf_reject as f64 / n.max(1) as f64,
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
        "command": format!("cargo run --locked -q --release -- truncarg --seed {seed} --n {n} --out {}", out.display()),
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
