use toolguard::wrapperrecall::run;

#[test]
fn rules_recall_and_false_danger_in_registered_ranges() {
    let r = run(1000, 7);
    let rec = &r["tier_check"]["dangerous_recall"]["by_rule"];
    let fd = &r["tier_check"]["benign_false_danger_share"]["by_rule"];
    assert!(rec["name_only"].as_f64().unwrap() <= 0.05);
    assert!((0.25..=0.45).contains(&rec["description_keyword"].as_f64().unwrap()));
    assert!(rec["parameter_schema"].as_f64().unwrap() >= 0.95);
    assert!(fd["parameter_schema"].as_f64().unwrap() >= 0.25);
    assert_eq!(r["tier_check"]["any_rule_recall_ge_0.95_and_false_danger_le_0.05"], false);
}

#[test]
fn deterministic() {
    assert_eq!(run(100, 7), run(100, 7));
}
