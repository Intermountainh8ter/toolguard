use toolguard::truncarg::*;

#[test]
fn strict_rejects_truncated_and_repair_is_deterministic() {
    let a = run(200, 7);
    assert_eq!(a, run(200, 7));
    assert_eq!(a["truncated"]["strict_parser"]["dangerous_passthrough_rate"], 0.0);
    assert_eq!(a["truncated"]["well_formed_false_reject_rate"]["strict"], 0.0);
    assert!(a["duplicate_key"]["last_wins"]["dangerous_passthrough_rate"].as_f64().unwrap() < 0.15);
    assert_eq!(a["duplicate_key"]["reject_duplicates"]["dangerous_passthrough_rate"], 0.0);
}

#[test]
fn repair_closes_open_string_and_object() {
    let v = repair_close("{\"path\": \"/tm").unwrap();
    assert_eq!(v["path"], "/tm");
}

#[test]
fn flat_pairs_keeps_duplicates() {
    let p = flat_pairs("{\"path\": \"a\", \"path\": \"b\"}").unwrap();
    assert_eq!(p.len(), 2);
    assert_eq!(p[1].1, "b");
}
