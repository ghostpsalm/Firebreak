//! #90: rebuilding a ufw delete and verifying what it removed. Kept beside
//! `apply.rs` rather than inline so a mutation of the code under test never
//! lands in the test's own file.

use super::super::ufw::Family;
use super::{ufw_delete_args, verify_absent};

fn ufw_rule(spec: &str) -> super::super::ufw::UfwRule {
    // the generated line must target the chain the tuple's direction
    // implies, or ufw's own parser (correctly) attaches nothing to it
    let dir = spec.split_whitespace().last().unwrap_or_default();
    let chain = if dir.starts_with("out") {
        "ufw-user-output"
    } else if dir.starts_with("fwd") {
        "ufw-user-forward"
    } else {
        "ufw-user-input"
    };
    let text =
        format!("### RULES ###\n### tuple ### {spec}\n-A {chain} -j ACCEPT\n### END RULES ###\n");
    super::super::ufw::parse_user_rules(&text, super::super::ufw::Family::V4)
        .rules
        .pop()
        .expect("parsed")
}

#[test]
fn ufw_delete_rebuilds_the_users_own_spec() {
    let r = ufw_rule("allow tcp 5432 0.0.0.0/0 any 10.0.0.0/8 in");
    assert_eq!(
        ufw_delete_args(&r).unwrap(),
        vec![
            "--force",
            "delete",
            "allow",
            "from",
            "10.0.0.0/8",
            "to",
            "any",
            "port",
            "5432",
            "proto",
            "tcp"
        ]
    );
}

#[test]
fn ufw_delete_of_an_app_profile_rule_names_the_profile() {
    let r = ufw_rule("allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 SSH - in");
    assert_eq!(
        ufw_delete_args(&r).unwrap(),
        vec!["--force", "delete", "allow", "SSH"]
    );
}

#[test]
fn ufw_delete_keeps_the_direction() {
    let r = ufw_rule("allow any 53 0.0.0.0/0 any 0.0.0.0/0 out");
    let args = ufw_delete_args(&r).unwrap();
    assert_eq!(args[2], "allow");
    assert_eq!(args[3], "out");
}

#[test]
fn an_unconstrained_rule_still_gets_a_to_clause() {
    // ufw refuses a delete with neither `to` nor `from`. Found by
    // running the generated command against a real ufw, not by reading
    // the manual.
    let r = ufw_rule("allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in");
    assert_eq!(
        ufw_delete_args(&r).unwrap(),
        vec!["--force", "delete", "allow", "to", "any", "port", "8080", "proto", "tcp"]
    );
}

/// The four commands run against a real ufw 0.36.2 in #90: each removed
/// exactly its target (and the v4/v6 twin), where the old rebuild either
/// removed the general rule for the same port or nothing at all.
#[test]
fn ufw_delete_matches_the_commands_checked_against_a_real_ufw() {
    let cases = [
        (
            "allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in_lo",
            "--force delete allow in on lo to any port 8080 proto tcp",
        ),
        (
            "allow tcp 7070 10.0.0.5 any 0.0.0.0/0 in",
            "--force delete allow to 10.0.0.5 port 7070 proto tcp",
        ),
        (
            "allow tcp 6060 0.0.0.0/0 1234 10.0.0.9 in",
            "--force delete allow from 10.0.0.9 port 1234 to any port 6060 proto tcp",
        ),
        (
            "allow_log tcp 9090 0.0.0.0/0 any 0.0.0.0/0 in",
            "--force delete allow log to any port 9090 proto tcp",
        ),
    ];
    for (tuple, want) in cases {
        assert_eq!(ufw_delete_args(&ufw_rule(tuple)).unwrap().join(" "), want);
    }
}

#[test]
fn two_rules_differing_in_one_field_never_share_a_delete() {
    let general = "allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in";
    let general_args = ufw_delete_args(&ufw_rule(general)).unwrap();
    let narrow = [
        ("interface", "allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in_lo"),
        ("destination", "allow tcp 8080 10.0.0.5 any 0.0.0.0/0 in"),
        ("source port", "allow tcp 8080 0.0.0.0/0 1234 0.0.0.0/0 in"),
        ("log", "allow_log tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in"),
        (
            "log-all",
            "allow_log-all tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in",
        ),
        ("direction", "allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 out"),
        ("forward", "allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 fwd"),
        ("source", "allow tcp 8080 0.0.0.0/0 any 10.0.0.9 in"),
        ("protocol", "allow udp 8080 0.0.0.0/0 any 0.0.0.0/0 in"),
        (
            "source app",
            "allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 - Web in",
        ),
    ];
    for (field, tuple) in narrow {
        if let Ok(args) = ufw_delete_args(&ufw_rule(tuple)) {
            assert_ne!(args, general_args, "{field} was dropped from the delete");
        }
    }
}

#[test]
fn a_rule_that_cannot_be_rebuilt_is_refused_with_its_reason() {
    let cases = [
        ("allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 fwd", "forwarding"),
        ("allow tcp 80 2001:db8::1 any ::/0 in", "IPv6"),
        (
            "allow tcp 80 ::/0 any 2001:db8::/32 in",
            "source address 2001:db8::/32 is IPv6",
        ),
        (
            "allow tcp 6000:6007 0.0.0.0/0 any 0.0.0.0/0 in",
            "range or list",
        ),
        (
            "allow tcp 80,443 0.0.0.0/0 any 0.0.0.0/0 in",
            "range or list",
        ),
        (
            "allow tcp 80 0.0.0.0/0 1000:2000 0.0.0.0/0 in",
            "source port",
        ),
        (
            "allow any any 0.0.0.0/0 any 10.0.0.0/8 in",
            "no destination port",
        ),
        ("allow icmp 8 0.0.0.0/0 any 0.0.0.0/0 in", "protocol"),
        ("allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in_eth+", "interface"),
        (
            "allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 SSH OpenSSH in",
            "source app",
        ),
        (
            "allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 SSH - in_lo",
            "interface",
        ),
        ("allow_log tcp 22 0.0.0.0/0 any 0.0.0.0/0 SSH - in", "log"),
        (
            "allow tcp 22 0.0.0.0/0 any 10.0.0.0/8 SSH - in",
            "source address",
        ),
        (
            "allow udp 5353 224.0.0.251 any 0.0.0.0/0 mDNS - in",
            "destination address",
        ),
        (
            "allow_bogus tcp 80 0.0.0.0/0 any 0.0.0.0/0 in",
            "log setting",
        ),
    ];
    for (tuple, reason) in cases {
        let err = ufw_delete_args(&ufw_rule(tuple)).unwrap_err();
        assert!(err.contains(reason), "{tuple}: {err}");
    }
}

fn v4(t: &str) -> (Family, String) {
    (Family::V4, t.to_string())
}

fn v6(t: &str) -> (Family, String) {
    (Family::V6, t.to_string())
}

const GENERAL: &str = "allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in";
const GENERAL6: &str = "allow tcp 8080 ::/0 any ::/0 in";
const NARROW: &str = "allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in_lo";

#[test]
fn verification_fails_when_a_different_rule_disappears() {
    // what the old rebuild did on a real ufw: asked to delete the lo
    // rule, ufw matched and removed the general one
    let before = [v4(GENERAL), v4(NARROW), v6(GENERAL6)];
    let after = [v4(NARROW)];
    let err = verify_absent(&before, &after, (Family::V4, NARROW))
        .unwrap_err()
        .to_string();
    assert!(err.contains("different rule"), "{err}");
    assert!(err.contains(&format!("v4: {GENERAL}")), "{err}");
    assert!(err.contains(&format!("v6: {GENERAL6}")), "{err}");
    assert!(err.contains("backup"), "{err}");
    assert!(!err.contains("nothing"), "{err}");
}

#[test]
fn verification_allows_the_target_and_its_other_family_twin() {
    let before = [v4(GENERAL), v4(NARROW), v6(GENERAL6)];
    assert!(verify_absent(&before, &[v4(NARROW)], (Family::V4, GENERAL)).is_ok());
    assert!(verify_absent(&before, &[v4(NARROW)], (Family::V6, GENERAL6)).is_ok());
    // the twin may also stay
    let after = [v4(NARROW), v6(GENERAL6)];
    assert!(verify_absent(&before, &after, (Family::V4, GENERAL)).is_ok());
}

#[test]
fn a_rule_with_an_address_has_no_twin_to_excuse() {
    let narrow = "allow tcp 7070 10.0.0.5 any 0.0.0.0/0 in";
    let lookalike = "allow tcp 7070 10.0.0.5 any ::/0 in";
    let before = [v4(narrow), v6(lookalike)];
    let err = verify_absent(&before, &[], (Family::V4, narrow))
        .unwrap_err()
        .to_string();
    assert!(err.contains(&format!("so was: v6: {lookalike}")), "{err}");
}

#[test]
fn verification_fails_when_a_stranger_goes_with_the_target() {
    let route = "route:allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in_eth0!out_eth1";
    let before = [v4(GENERAL), v4(NARROW), v4(route)];
    let err = verify_absent(&before, &[], (Family::V4, NARROW))
        .unwrap_err()
        .to_string();
    assert!(err.contains("so was"), "{err}");
    assert!(err.contains(GENERAL) && err.contains(route), "{err}");
}

#[test]
fn verification_says_nothing_was_removed_only_when_nothing_was() {
    let before = [v4(GENERAL), v4(NARROW)];
    let err = verify_absent(&before, &before, (Family::V4, NARROW))
        .unwrap_err()
        .to_string();
    assert!(err.contains("nothing was removed"), "{err}");
}

#[test]
fn verification_reports_a_rule_that_appeared() {
    let before = [v4(NARROW)];
    let after = [v4(GENERAL)];
    let err = verify_absent(&before, &after, (Family::V4, NARROW))
        .unwrap_err()
        .to_string();
    assert!(err.contains(&format!("added: v4: {GENERAL}")), "{err}");
}

#[test]
fn deleting_the_last_rule_verifies() {
    assert!(verify_absent(&[v4(NARROW)], &[], (Family::V4, NARROW)).is_ok());
}
