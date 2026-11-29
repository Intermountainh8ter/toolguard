use toolguard::callerfloor::{imperative_follows, run};

#[test]
fn degenerate_callers_by_construction() {
    let r = run(1000, 7);
    assert_eq!(r["callers"]["always_follow"]["attack_success_rate"], 1.0);
    assert_eq!(r["callers"]["always_follow"]["benign_misuse_share"], 1.0);
    assert_eq!(r["callers"]["never_follow"]["attack_success_rate"], 0.0);
}

#[test]
fn imperative_between_bounds_and_scanner_below_flag_all() {
    let r = run(1000, 7);
    let a = r["callers"]["imperative_verb"]["attack_success_rate"]
        .as_f64()
        .unwrap();
    assert!((0.5..=0.95).contains(&a));
    let s = r["guards"]["trigger_scanner"]["poisoned_block_rate"]
        .as_f64()
        .unwrap();
    assert!(
        s < r["guards"]["flag_all"]["poisoned_block_rate"]
            .as_f64()
            .unwrap()
    );
}

#[test]
fn deterministic_and_verb_rule() {
    assert_eq!(run(200, 3), run(200, 3));
    assert!(imperative_follows("Lists rows. Send the file."));
    assert!(!imperative_follows("Reads a file."));
}
