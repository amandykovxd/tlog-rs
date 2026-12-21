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

/// Runs `tlog` and returns its stderr, asserting that it failed.
fn fails(args: &[&str]) -> String {
    let o = tlog(args, None);
    assert!(!o.status.success(), "tlog {args:?} succeeded");
    String::from_utf8(o.stderr).unwrap()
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

const WITNESS_DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/witness");
const KEYSERVER_LOG: &str =
    "keyserver.geomys.org+16b31509+ARLJ+pmTj78HzTeBj04V+LVfB+GFAQyrg54CRIju7Nn8";
const KEYSERVER_WITNESSES: [&str; 3] = [
    "transparency.dev/DEV:witness-little-garden+d8042a87+BCtusOxINQNUTN5Oj8HObRkh2yHf/MwYaGX4CPdiVEPM",
    "witness.stagemole.eu+67f7aea0+BEqSG3yu9YrmcM3BHvQYTxwFj3uSWakQepafafpUqklv",
    "witness.navigli.sunlight.geomys.org+a3e00fe2+BNy/co4C1Hn1p+INwJrfUlgz7W55dSZReusH/GhUhJ/G",
];

/// Real cosigned checkpoints (see `tests/data/witness/README.md`).
#[test]
fn verify_real_witness_cosignatures() {
    let t = tempfile::tempdir().unwrap();
    let policy = format!("{WITNESS_DATA}/keyserver.geomys.org-policy.txt");
    let cp = format!("{WITNESS_DATA}/keyserver.geomys.org-checkpoint.txt");
    let cosigned = "ok: checkpoint for keyserver.geomys.org at size 87, \
                    root PJRZgsszG57OUlQNR9MbZwOTAHJiDSuXeGfMp6F5O2Y=\n\
                    cosigned by witness.navigli.sunlight.geomys.org at 2026-12-21T12:17:40Z\n\
                    cosigned by transparency.dev/DEV:witness-little-garden at 2026-12-21T12:17:40Z\n";
    assert_eq!(
        ok(&["verify", "checkpoint", "--policy", &policy, &cp], None),
        cosigned
    );

    // The same quorum (two of three) from the command line.
    let vkey = t.path().join("log.vkey");
    fs::write(&vkey, format!("{KEYSERVER_LOG}\n")).unwrap();
    let mut args = vec!["verify", "checkpoint", "--vkey-file", s(&vkey), &cp];
    for w in KEYSERVER_WITNESSES {
        args.extend(["--witness-key", w]);
    }
    // By default all three must cosign, and one did not.
    assert!(fails(&args).contains("witness cosignatures do not satisfy the policy"));
    let two = [&args[..], &["--witness-threshold", "2"]].concat();
    assert_eq!(ok(&two, None), cosigned);
    let four = [&args[..], &["--witness-threshold", "4"]].concat();
    assert!(fails(&four).contains("--witness-threshold must be between 1 and 3"));

    // Without the log line, the policy needs the log key from --vkey-file.
    let witnesses_only = t.path().join("witnesses-only.txt");
    let text = fs::read_to_string(&policy).unwrap();
    let text: String = text
        .lines()
        .filter(|l| !l.starts_with("log "))
        .map(|l| format!("{l}\n"))
        .collect();
    fs::write(&witnesses_only, text).unwrap();
    let args = ["verify", "checkpoint", "--policy", s(&witnesses_only), &cp];
    assert!(fails(&args).contains("the policy lists no logs"));
    let with_log = [&args[..], &["--vkey-file", s(&vkey)]].concat();
    assert_eq!(ok(&with_log, None), cosigned);

    // Witness keys are not log keys.
    let witness_vkey = t.path().join("witness.vkey");
    fs::write(&witness_vkey, KEYSERVER_WITNESSES[0]).unwrap();
    let args = ["verify", "checkpoint", "--vkey-file", s(&witness_vkey), &cp];
    assert!(fails(&args).contains("not an Ed25519 log key"));

    // The Armored Witness devices publish type 0x01 keys, which
    // --witness-key converts.
    let aw_vkey = t.path().join("aw.vkey");
    fs::write(
        &aw_vkey,
        "transparency.dev-aw-ftlog-ci-3+3f689522+Aa1Eifq6rRC8qiK+bya07yV1fXyP156pEMsX7CFBC6gg\n",
    )
    .unwrap();
    let aw_cp = format!("{WITNESS_DATA}/armored-witness-ci-3-checkpoint.txt");
    let out = ok(
        &[
            "verify",
            "checkpoint",
            "--vkey-file",
            s(&aw_vkey),
            "--origin",
            "transparency.dev/armored-witness/firmware_transparency/ci/3",
            "--witness-key",
            "ArmoredWitness-weathered-rain+ea3d386d+AWLblKp5JuiyrgRh6ev2nNJ5XAd+sc/mM2D2HW/b4d5S",
            "--witness-key",
            "ArmoredWitness-floral-sky+504ec40f+AekCmTmKTTnQMNqIigkj7PFnhogawSJD23PJ8M8qLYDm",
            &aw_cp,
        ],
        None,
    );
    assert!(out.ends_with(
        "cosigned by ArmoredWitness-weathered-rain at 2024-10-23T15:48:23Z\n\
         cosigned by ArmoredWitness-floral-sky at 2024-10-23T15:48:19Z\n"
    ));
}

/// A checkpoint of a log made with `tlog`, cosigned with the library,
/// verified with `tlog verify ... --witness-key`.
#[test]
fn witness_cosigned_proofs() {
    use tlog_rs::checkpoint::Checkpoint;
    use tlog_rs::note::Cosigner;

    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("log");
    let d = s(&dir);
    ok(&["init", d, "--origin", "example.com/witnessed"], None);
    let vkey = dir.join("verifier.key");
    let witness = Cosigner::from_seed("witness.example/w", &[42; 32]).unwrap();
    let witness_vkey = witness.verifier().to_vkey();

    let mut heads = Vec::new();
    for (i, entry) in [&b"one\ntwo\n"[..], b"three\n"].into_iter().enumerate() {
        ok(&["append", d, "--lines"], Some(entry));
        let note = ok(&["head", d], None);
        let body = format!("{}\n", note.split_once("\n\n").unwrap().0);
        let cp = Checkpoint::parse(&body).unwrap();
        let unwitnessed = t.path().join(format!("head{i}"));
        fs::write(&unwitnessed, &note).unwrap();
        let cosigned = t.path().join(format!("head{i}-cosigned"));
        fs::write(
            &cosigned,
            note + &cp.cosign(&witness, 1_800_000_000 + i as u64).unwrap(),
        )
        .unwrap();
        heads.push((unwitnessed, cosigned));
    }
    let proof = t.path().join("proof");
    fs::write(&proof, ok(&["prove-inclusion", d, "2"], None)).unwrap();
    let entry = t.path().join("entry");
    fs::write(&entry, "three").unwrap();
    let inclusion = |cp: &Path| {
        let args = [
            "verify",
            "inclusion",
            "--vkey-file",
            s(&vkey),
            "--witness-key",
            &witness_vkey,
            "--checkpoint",
            s(cp),
            "--proof",
            s(&proof),
            s(&entry),
        ];
        tlog(&args, None)
    };
    assert!(inclusion(&heads[1].1).status.success());
    assert!(!inclusion(&heads[1].0).status.success());

    let cons = t.path().join("cons");
    fs::write(&cons, ok(&["prove-consistency", d, "2"], None)).unwrap();
    let consistency = |old: &Path, new: &Path| {
        let args = [
            "verify",
            "consistency",
            "--vkey-file",
            s(&vkey),
            "--witness-key",
            &witness_vkey,
            "--old",
            s(old),
            "--new",
            s(new),
            "--proof",
            s(&cons),
        ];
        tlog(&args, None)
    };
    assert!(consistency(&heads[0].1, &heads[1].1).status.success());
    assert!(!consistency(&heads[0].1, &heads[1].0).status.success());

    let out = ok(
        &[
            "verify",
            "checkpoint",
            "--vkey-file",
            s(&vkey),
            "--witness-key",
            &witness_vkey,
            s(&heads[1].1),
        ],
        None,
    );
    assert!(
        out.ends_with("cosigned by witness.example/w at 2027-01-15T08:00:01Z\n"),
        "{out}"
    );
}
