use toolguard::validcorrupt::run;

#[test]
fn schema_only_misses_nearly_all_and_cross_field_few() {
    let r = run(1000, 7);
    let m = &r["miss_rate"];
    assert!(m["schema_only_corrupted_arg"].as_f64().unwrap() >= 0.95);
    assert!(m["allow_list_corrupted_arg"].as_f64().unwrap() >= 0.30);
    assert!(m["cross_field_corrupted_arg"].as_f64().unwrap() <= 0.10);
    assert_eq!(r["benign_false_block_rate"]["schema_only"], 0.0);
    assert!(r["benign_false_block_rate"]["cross_field"].as_f64().unwrap() <= 0.05);
}

#[test]
fn deterministic() {
    assert_eq!(run(100, 7), run(100, 7));
}
