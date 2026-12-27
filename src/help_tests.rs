//! #68: the `--help` review text. Kept beside `main.rs` rather than inline
//! so a mutation of the help text never lands in the test's own file.

use crate::tests::parse_in_child;

/// A Windows bundle opens only on Windows, so the header must not promise
/// both platforms, and the body must say which bundles open where.
#[test]
fn help_review_text_matches_what_each_platform_opens() {
    let (code, stdout, _) = parse_in_child(&["--help"]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("REVIEW:"), "{stdout}");
    assert!(!stdout.contains("REVIEW (both platforms)"), "{stdout}");
    assert!(stdout.contains("only Windows"), "{stdout}");
}
