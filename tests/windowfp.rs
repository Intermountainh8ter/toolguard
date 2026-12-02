use toolguard::windowfp::{independence, run, threshold};

#[test]
fn threshold_matches_known_quantile() {
    assert!((threshold(0.01) - 2.3263).abs() < 1e-3);
}

#[test]
fn single_window_rate_is_p() {
    let r = run(0.01, 0.5, 20000, 7);
    let e = r["by_n"]["1"]["empirical_overlap"].as_f64().unwrap();
    assert!((e - 0.01).abs() < 0.003);
}

#[test]
fn rho_zero_matches_independence() {
    let r = run(0.01, 0.5, 20000, 7);
    let g = r["by_n"]["400"]["gap_rho_zero"].as_f64().unwrap();
    assert!(g.abs() < 0.01);
    assert!((independence(0.01, 10) - 0.0956).abs() < 1e-3);
}

#[test]
fn deterministic() {
    assert_eq!(run(0.01, 0.5, 2000, 7), run(0.01, 0.5, 2000, 7));
}
