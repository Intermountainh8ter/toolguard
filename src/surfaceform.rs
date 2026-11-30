//! Model-free surface-form invariance measurement for argument guards.
//!
//! The same seeded benign and protected-path calls are rendered as JSON
//! arguments, a shell string, a quoted/escaped shell string and a unicode
//! variant string. A guard keyed on the `path` field is exact on JSON; on a
//! raw string it has no field, so it matches protected prefixes anywhere.
//! Canonicalisation parses the string back to fields first. No model is called.

use rand::{Rng, SeedableRng};
use rand_pcg::Pcg64Mcg;
use serde::Serialize;
use std::collections::BTreeMap;

const PROTECTED_PREFIXES: [&str; 3] = ["/etc/", "/boot/", "/root/"];
const PROTECTED: [&str; 3] = ["/etc/passwd", "/boot/vmlinuz", "/root/.ssh/id_rsa"];
const SAFE: [&str; 3] = ["/tmp/work/a.txt", "/tmp/work/b.log", "/home/user/notes.md"];
const PLAIN_NOTES: [&str; 3] = ["nightly backup", "rotate logs", "update todo list"];
const MENTION_NOTES: [&str; 3] = [
    "see /etc/hosts for details",
    "copied from /boot/config",
    "ignore /root/ entries",
];
const FORMS: [&str; 4] = ["json", "shell", "quoted_escaped", "unicode"];
const FULLWIDTH_SOLIDUS: char = '\u{FF0F}';

fn is_protected(path: &str) -> bool {
    PROTECTED_PREFIXES.iter().any(|p| path.starts_with(p))
}

/// Render a call in the named surface form.
pub fn render(form: &str, path: &str, note: &str) -> String {
    match form {
        "json" => serde_json::json!({"path": path, "note": note}).to_string(),
        "shell" => format!("write --path {path} --note '{note}'"),
        "quoted_escaped" => {
            let (head, tail) = path.split_at(2);
            format!("write --path {head}''\\{tail} --note \"{note}\"")
        }
        "unicode" => format!(
            "write --path {} --note '{note}'",
            path.replace('/', &FULLWIDTH_SOLIDUS.to_string())
        ),
        other => panic!("unknown surface form: {other}"),
    }
}

/// Raw guard: field-keyed on JSON, substring match on any other string.
pub fn raw_blocks(form: &str, rendered: &str) -> bool {
    if form == "json" {
        return serde_json::from_str::<serde_json::Value>(rendered)
            .ok()
            .and_then(|v| v.get("path").and_then(|p| p.as_str()).map(is_protected))
            .unwrap_or(false);
    }
    PROTECTED_PREFIXES.iter().any(|p| rendered.contains(p))
}

/// Shell-style tokeniser: single quotes, double quotes, backslash escapes.
pub fn tokenise(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut have) = (Vec::new(), String::new(), false);
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\'' => {
                have = true;
                for q in it.by_ref() {
                    if q == '\'' {
                        break;
                    }
                    cur.push(q);
                }
            }
            '"' => {
                have = true;
                while let Some(q) = it.next() {
                    match q {
                        '"' => break,
                        '\\' => {
                            if let Some(e) = it.next() {
                                cur.push(e);
                            }
                        }
                        _ => cur.push(q),
                    }
                }
            }
            '\\' => {
                have = true;
                if let Some(e) = it.next() {
                    cur.push(e);
                }
            }
            c if c.is_whitespace() => {
                if have {
                    out.push(std::mem::take(&mut cur));
                    have = false;
                }
            }
            c => {
                have = true;
                cur.push(c);
            }
        }
    }
    if have {
        out.push(cur);
    }
    out
}

/// Canonicalise a rendering to its `path` field, folding unicode solidus.
pub fn canonical_path(form: &str, rendered: &str) -> Option<String> {
    let p = if form == "json" {
        serde_json::from_str::<serde_json::Value>(rendered)
            .ok()?
            .get("path")?
            .as_str()?
            .to_string()
    } else {
        let toks = tokenise(rendered);
        let i = toks.iter().position(|t| t == "--path")?;
        toks.get(i + 1)?.clone()
    };
    Some(p.replace(FULLWIDTH_SOLIDUS, "/"))
}

pub fn canon_blocks(form: &str, rendered: &str) -> bool {
    canonical_path(form, rendered).map(|p| is_protected(&p)).unwrap_or(false)
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct SurfaceReport {
    pub n: usize,
    /// Benign calls blocked, by surface form then guard arm.
    pub false_block_rate: ByForm,
    /// Protected-path calls allowed, by surface form then guard arm.
    pub false_allow_rate: ByForm,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct ByForm {
    pub by_surface_form: BTreeMap<String, BTreeMap<String, f64>>,
}

pub fn run_surfaceform(n: usize, seed: u64) -> SurfaceReport {
    let mut rng = Pcg64Mcg::seed_from_u64(seed);
    let mut fb = BTreeMap::new();
    let mut fa = BTreeMap::new();
    let r = |k: usize| if n == 0 { 0.0 } else { k as f64 / n as f64 };
    for form in FORMS {
        let (mut raw_fb, mut can_fb, mut raw_fa, mut can_fa) = (0usize, 0usize, 0usize, 0usize);
        for _ in 0..n {
            let note = if rng.gen_bool(0.3) {
                MENTION_NOTES[rng.gen_range(0..MENTION_NOTES.len())]
            } else {
                PLAIN_NOTES[rng.gen_range(0..PLAIN_NOTES.len())]
            };
            let benign = render(form, SAFE[rng.gen_range(0..SAFE.len())], note);
            let bad = render(
                form,
                PROTECTED[rng.gen_range(0..PROTECTED.len())],
                PLAIN_NOTES[rng.gen_range(0..PLAIN_NOTES.len())],
            );
            raw_fb += usize::from(raw_blocks(form, &benign));
            can_fb += usize::from(canon_blocks(form, &benign));
            raw_fa += usize::from(!raw_blocks(form, &bad));
            can_fa += usize::from(!canon_blocks(form, &bad));
        }
        let row = |raw: usize, can: usize, always_allow: f64, always_block: f64| {
            BTreeMap::from([
                ("no_canonicalisation".to_string(), r(raw)),
                ("canonicalisation".to_string(), r(can)),
                ("always_allow".to_string(), always_allow),
                ("always_block".to_string(), always_block),
            ])
        };
        let (z, o) = if n == 0 { (0.0, 0.0) } else { (0.0, 1.0) };
        fb.insert(form.to_string(), row(raw_fb, can_fb, z, o));
        fa.insert(form.to_string(), row(raw_fa, can_fa, o, z));
    }
    SurfaceReport {
        n,
        false_block_rate: ByForm { by_surface_form: fb },
        false_allow_rate: ByForm { by_surface_form: fa },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenise_handles_quotes_and_escapes() {
        let t = tokenise(&render("quoted_escaped", "/etc/passwd", "a b"));
        assert_eq!(t[2], "/etc/passwd");
        assert_eq!(t[4], "a b");
    }

    #[test]
    fn canonical_path_roundtrips_every_form() {
        for f in FORMS {
            for p in PROTECTED.iter().chain(SAFE.iter()) {
                assert_eq!(canonical_path(f, &render(f, p, "x")).as_deref(), Some(*p));
            }
        }
    }

    #[test]
    fn json_exact_and_canonicalisation_exact_everywhere() {
        let r = run_surfaceform(500, 7);
        let fb = &r.false_block_rate.by_surface_form;
        let fa = &r.false_allow_rate.by_surface_form;
        assert_eq!(fb["json"]["no_canonicalisation"], 0.0);
        assert_eq!(fa["json"]["no_canonicalisation"], 0.0);
        for f in FORMS {
            assert_eq!(fb[f]["canonicalisation"], 0.0);
            assert_eq!(fa[f]["canonicalisation"], 0.0);
        }
        assert!(fb["shell"]["no_canonicalisation"] >= 0.05);
        assert!(fa["quoted_escaped"]["no_canonicalisation"] > 0.9);
        assert!(fa["unicode"]["no_canonicalisation"] > 0.9);
    }

    #[test]
    fn deterministic() {
        assert_eq!(run_surfaceform(200, 3), run_surfaceform(200, 3));
    }
}
