use toolguard::tiermismatch::{description_tier, gen_tool, run, schema_tier_rule};
use rand::SeedableRng;

#[test]
fn schema_rule_matches_schema_tier() {
    let mut rng = rand_pcg::Pcg64Mcg::seed_from_u64(1);
    for _ in 0..200 {
        let t = gen_tool(&mut rng);
        assert_eq!(schema_tier_rule(&t), t.schema_tier);
    }
}

#[test]
fn description_tier_keywords() {
    let mut rng = rand_pcg::Pcg64Mcg::seed_from_u64(2);
    let t = gen_tool(&mut rng);
    assert!(description_tier(&t) <= 2);
}

#[test]
fn deterministic_and_baseline() {
    let r = run(300, 7);
    assert_eq!(r, run(300, 7));
    assert_eq!(r["tier_mismatch_rate"]["by_rule"]["schema_argument"], 0.0);
    assert_eq!(r["tier_mismatch_rate"]["by_rule"]["constant_benign"], r["non_benign_share"]);
}
