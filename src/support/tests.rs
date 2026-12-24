use super::*;

const BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

#[test]
fn support_file_starts_with_utf8_bom() {
    let text = "rule — name…";
    let bytes = to_file_bytes(text);
    assert_eq!(bytes[..3], BOM);
    assert_eq!(&bytes[3..], text.as_bytes());
}

#[test]
fn bom_is_written_once() {
    let s = String::from_utf8(to_file_bytes("a — b")).unwrap();
    assert_eq!(s.matches('\u{FEFF}').count(), 1);
    assert!(s.starts_with('\u{FEFF}'));
}

// Off Windows every probe fails fast and is reported as text, so the
// whole export runs here without touching anything; on Windows it would
// shell out to PowerShell and auditpol for real.
#[cfg(not(windows))]
#[test]
fn export_writes_the_file_with_a_bom() {
    let path = crate::syspath::scratch_path("support", "txt");
    export(&path).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(bytes[..3], BOM);
    let s = String::from_utf8(bytes[3..].to_vec()).unwrap();
    assert!(s.starts_with("firebreak support export"));
    assert!(s.contains('—'));
    assert!(!s.contains('\u{FEFF}'));
}
