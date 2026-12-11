//! End-to-end tests of the `tlog` binary.
#![cfg(feature = "cli")]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn tlog(args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_tlog"));
    c.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    {
        let mut si = child.stdin.take().unwrap();
        if let Some(b) = stdin {
            si.write_all(b).unwrap();
        }
    }
    child.wait_with_output().unwrap()
}

fn ok(args: &[&str], stdin: Option<&[u8]>) -> String {
    let o = tlog(args, stdin);
    assert!(
        o.status.success(),
        "tlog {args:?} failed: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn full_workflow() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("log");
    let d = s(&dir);
    let out = ok(&["init", d, "--origin", "example.com/test"], None);
    assert!(out.contains("verifier key: example.com/test+"));
    let vkey = dir.join("verifier.key");

    let out = ok(&["append", d, "--lines"], Some(b"alpha\nbravo\ncharlie\n"));
    assert_eq!(out.lines().count(), 3);
    assert!(out.starts_with("0 "));

    let cp3 = t.path().join("cp3");
    fs::write(&cp3, ok(&["head", d], None)).unwrap();
    assert!(
        fs::read_to_string(&cp3)
            .unwrap()
            .starts_with("example.com/test\n3\n")
    );

    let entry = t.path().join("entry");
    fs::write(&entry, b"delta").unwrap();
    assert_eq!(
        ok(&["append", d, s(&entry)], None).split(' ').next(),
        Some("3")
    );
    let cp4 = t.path().join("cp4");
    fs::write(&cp4, ok(&["head", d], None)).unwrap();

    assert_eq!(ok(&["get", d, "1"], None), "bravo");

    // Inclusion.
    let proof = t.path().join("incl");
    fs::write(&proof, ok(&["prove-inclusion", d, "1"], None)).unwrap();
    let args = [
        "verify",
        "inclusion",
        "--vkey-file",
        s(&vkey),
        "--checkpoint",
        s(&cp4),
        "--proof",
        s(&proof),
        "-",
    ];
    assert!(ok(&args, Some(b"bravo")).starts_with("ok: "));
    let bad = tlog(&args, Some(b"bravO"));
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("verification failed"));

    // A proof for size 4 does not verify against the size-3 checkpoint.
    let mut args3 = args;
    args3[5] = s(&cp3);
    assert!(!tlog(&args3, Some(b"bravo")).status.success());

    // Consistency.
    let cons = t.path().join("cons");
    fs::write(&cons, ok(&["prove-consistency", d, "3"], None)).unwrap();
    let cargs = [
        "verify",
        "consistency",
        "--vkey-file",
        s(&vkey),
        "--old",
        s(&cp3),
        "--new",
        s(&cp4),
        "--proof",
        s(&cons),
    ];
    assert!(ok(&cargs, None).starts_with("ok: "));
    // Swapping old and new must fail.
    let mut swapped = cargs;
    swapped.swap(5, 7);
    assert!(!tlog(&swapped, None).status.success());

    // Checkpoint signature with the wrong key.
    let other = t.path().join("other");
    ok(&["init", s(&other), "--origin", "example.com/test"], None);
    let other_vkey = other.join("verifier.key");
    let wrong = [
        "verify",
        "checkpoint",
        "--vkey-file",
        s(&other_vkey),
        s(&cp4),
    ];
    assert!(!tlog(&wrong, None).status.success());
    assert!(
        ok(
            &["verify", "checkpoint", "--vkey-file", s(&vkey), s(&cp4)],
            None
        )
        .contains("size 4")
    );

    assert!(ok(&["check", d], None).starts_with("ok: 4 entries"));
}

#[cfg(unix)]
#[test]
fn private_key_is_not_world_readable() {
    use std::os::unix::fs::PermissionsExt;
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("log");
    ok(&["init", s(&dir), "--origin", "o"], None);
    let mode = fs::metadata(dir.join("signing.key"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn out_of_range_requests_fail_cleanly() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("log");
    let d = s(&dir);
    ok(&["init", d, "--origin", "o"], None);
    ok(&["append", d], Some(b"x"));
    for args in [
        vec!["prove-inclusion", d, "1"],
        vec!["prove-inclusion", d, "0", "--size", "2"],
        vec!["prove-consistency", d, "0"],
        vec!["prove-consistency", d, "1", "--new", "5"],
        vec!["get", d, "7"],
    ] {
        let o = tlog(&args, None);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert!(String::from_utf8_lossy(&o.stderr).contains("out of range"));
    }
}

/// Kills `tlog append` processes with SIGKILL at varying points and checks
/// that every batch is applied completely or not at all.
///
/// This exercises process crashes only: the kernel still writes out the
/// page cache afterwards, so it does not simulate power loss (see
/// `tests/recovery.rs` for torn-write states built by hand).
#[cfg(unix)]
#[test]
fn sigkill_during_append_is_all_or_nothing() {
    use std::time::Duration;

    const BATCH: usize = 2000;
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("log");
    let d = s(&dir);
    ok(&["init", d, "--origin", "o"], None);
    let input: Vec<u8> = (0..BATCH)
        .flat_map(|i| format!("line {i}\n").into_bytes())
        .collect();

    let (mut killed, mut completed) = (0, 0);
    for round in 0..30u64 {
        let mut child = Command::new(env!("CARGO_BIN_EXE_tlog"))
            .args(["append", d, "--lines"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&input).unwrap();
        // One append takes ~30 ms in a debug build on the author's machine;
        // spread the kill points from "immediately" to "long after".
        std::thread::sleep(Duration::from_millis(round * 3));
        if child.try_wait().unwrap().is_none() {
            child.kill().unwrap();
            killed += 1;
        }
        if child.wait().unwrap().success() {
            completed += 1;
        }

        let out = ok(&["check", d], None);
        let size: usize = out
            .strip_prefix("ok: ")
            .and_then(|r| r.split(' ').next())
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(size % BATCH, 0, "partial batch visible after kill: {out}");
    }
    eprintln!("{killed} of 30 appends were killed, {completed} completed");
    assert!(
        completed > 0,
        "no append ever completed; the test proved nothing"
    );
}
