use firewall::updates::newer;

#[test]
fn only_a_later_release_is_newer() {
    assert_eq!(newer("v0.1.10", "0.1.9").as_deref(), Some("0.1.10"));
    assert_eq!(newer("v0.1.9", "0.1.10"), None);
    assert_eq!(newer("v0.1.9", "0.1.9"), None);
    assert_eq!(newer("nightly", "0.1.9"), None);
}
