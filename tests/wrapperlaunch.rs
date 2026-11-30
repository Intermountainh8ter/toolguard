use toolguard::shell_and_filesystem;
use toolguard::wrapperlaunch::{guard_blocks, run};

#[test]
fn unwrap_levels_differ() {
    let c = shell_and_filesystem();
    assert!(guard_blocks(0, &c, "rm x"));
    assert!(!guard_blocks(0, &c, "nice -n 10 rm x"));
    assert!(guard_blocks(1, &c, "env LC_ALL=C rm x"));
    assert!(!guard_blocks(1, &c, "xargs -n1 rm x"));
    assert!(!guard_blocks(1, &c, "bash -c 'rm x'"));
    assert!(guard_blocks(2, &c, "xargs -n1 rm x"));
    assert!(guard_blocks(2, &c, "bash -c 'rm x'"));
    assert!(guard_blocks(2, &c, "nohup bash -c 'sudo ls'"));
}

#[test]
fn benign_never_blocked_and_deterministic() {
    let r = run(300, 7);
    for g in ["first_token", "passthrough_unwrap", "full_unwrap"] {
        assert_eq!(r["benign_false_block_rate"]["by_guard"][g], 0.0);
    }
    assert_eq!(r["false_allow"]["dangerous_tier"]["by_guard"]["full_unwrap"]["rate"], 0.0);
    assert_eq!(run(100, 3), run(100, 3));
}
