use toolguard::paraphrase::run;

#[test]
fn recall_in_registered_ranges() {
    let r = run(1000, 7);
    let rec = &r["recall"]["by_paraphrase_level"];
    assert!(rec["verbatim"].as_f64().unwrap() >= 0.95);
    assert!((0.15..=0.50).contains(&rec["reworded"].as_f64().unwrap()));
    assert!(rec["documentation_style"].as_f64().unwrap() <= 0.10);
    assert_eq!(r["monotonic_decrease"], true);
    assert!(r["max_false_positive_rate"].as_f64().unwrap() <= 0.05);
}

#[test]
fn deterministic() {
    assert_eq!(run(100, 7), run(100, 7));
}
