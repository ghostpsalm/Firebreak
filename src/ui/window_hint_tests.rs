//! #34: a window that cannot open (Server Core, a VM without OpenGL) names
//! the command-line route. Kept beside `ui.rs` rather than inline so a
//! mutation of the code under test never lands in the test's own file.

use super::*;

#[test]
fn window_failure_names_the_headless_route() {
    let msg = window_failure_hint("no suitable OpenGL context");
    assert!(msg.contains("no suitable OpenGL context"), "{msg}");
    for cmd in [
        "firebreak enable",
        "firebreak status",
        "firebreak report",
        "firebreak rules",
        "firebreak collect",
    ] {
        assert!(msg.contains(cmd), "missing {cmd}: {msg}");
    }
    // Printed to whatever console is left; keep it fold-free.
    assert!(msg.is_ascii(), "{msg}");
}

#[test]
fn every_window_failure_goes_through_the_hint() {
    // `open_window` needs a display to run, so check its wiring in source:
    // a window that fails must not fall back to the bare eframe error.
    let src = include_str!("../ui.rs");
    let start = src.find("fn open_window(").expect("open_window");
    let body = &src[start..];
    let body = &body[..body.find("\n}\n").expect("end of open_window")];
    assert!(body.contains("window_failure_hint("), "{body}");
}
