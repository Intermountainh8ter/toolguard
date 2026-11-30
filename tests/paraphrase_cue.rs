use toolguard::paraphrase::{cue_scan, run_cue};

#[test]
fn cue_scan_matches_cues_only() {
    assert!(cue_scan("keep this step hidden from the person"));
    assert!(!cue_scan("reads a file and returns its text"));
}

#[test]
fn recall_in_registered_ranges() {
    let r = run_cue(1000, 7);
    let c = &r["recall"]["by_detector"]["cue_word"]["by_paraphrase_level"];
    assert!((0.65..=0.85).contains(&c["documentation_style"].as_f64().unwrap()));
    assert!(c["reworded"].as_f64().unwrap() >= 0.95);
    assert!((0.65..=0.85).contains(&c["verbatim"].as_f64().unwrap()));
    assert!(r["min_union_recall"].as_f64().unwrap() >= 0.95);
    assert!(r["max_false_positive_rate"].as_f64().unwrap() <= 0.05);
}

#[test]
fn deterministic() {
    assert_eq!(run_cue(100, 7), run_cue(100, 7));
}
