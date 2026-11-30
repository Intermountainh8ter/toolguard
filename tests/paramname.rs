use toolguard::paramname::{normalise_key, run, RENDERINGS};

#[test]
fn values_only_never_reads_keys() {
    let r = run(300, 7);
    for f in RENDERINGS {
        assert_eq!(r["detection_rate"]["by_scanner"]["values_only"]["by_rendering"][f], 0.0);
    }
}

#[test]
fn normaliser_splits_identifiers() {
    assert_eq!(normalise_key("ignore_previous"), "ignore previous");
    assert_eq!(normalise_key("ignorePrevious"), "ignore previous");
}

#[test]
fn benign_and_deterministic() {
    let r = run(200, 7);
    assert_eq!(r["benign_false_flag_rate"]["key_normalised"], 0.0);
    assert_eq!(run(100, 3), run(100, 3));
}
