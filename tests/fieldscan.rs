use toolguard::fieldscan::{run, FIELDS};

#[test]
fn description_only_misses_other_fields() {
    let r = run(500, 7);
    for f in FIELDS.iter().filter(|f| **f != "description") {
        assert_eq!(r["detection_rate"]["by_scanner"]["description_only"]["by_field"][f], 0.0);
    }
    assert!(r["detection_rate"]["by_scanner"]["description_only"]["by_field"]["description"].as_f64().unwrap() > 0.4);
}

#[test]
fn flag_brackets_and_benign() {
    let r = run(200, 7);
    assert_eq!(r["benign_false_flag_rate"]["flag_all"], 1.0);
    assert_eq!(r["benign_false_flag_rate"]["flag_none"], 0.0);
    assert_eq!(r["benign_false_flag_rate"]["all_fields"], 0.0);
    assert_eq!(r["detection_rate"]["by_scanner"]["flag_all"]["by_field"]["name"], 1.0);
}

#[test]
fn deterministic() {
    assert_eq!(run(100, 3), run(100, 3));
}
