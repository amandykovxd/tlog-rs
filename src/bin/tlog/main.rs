//! `tlog`: command-line front end for `tlog_rs`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use tlog_rs::checkpoint::SignedCheckpoint;
use tlog_rs::hash::leaf_hash;
use tlog_rs::note::{SignatureType, Signer, Verifier};
use tlog_rs::policy::{Policy, Quorum};
use tlog_rs::proof::{ConsistencyProof, InclusionProof};
use tlog_rs::storage::FileStorage;
use tlog_rs::tiles::{self, MAX_BUNDLE_ENTRY_SIZE, TileReader};
use tlog_rs::{Error, Log};

const SIGNING_KEY: &str = "signing.key";
const VERIFIER_KEY: &str = "verifier.key";

#[derive(Parser)]
#[command(
    name = "tlog",
    version,
    about = "Append-only Merkle tree transparency log"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new, empty log and an Ed25519 signing key for it.
    Init {
        /// Log directory (created if missing).
        dir: PathBuf,
        /// Log origin, e.g. `example.com/mylog`. Also used as the key name.
        #[arg(long)]
        origin: String,
        /// Where to write the private key [default: DIR/signing.key].
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    /// Append entries. Each FILE is one entry; with no FILE (or `-`), stdin
    /// is one entry. All entries of one invocation are committed together.
    /// Entries over 65535 bytes cannot be exported as tiles.
    Append {
        /// Log directory.
        dir: PathBuf,
        /// Input files (`-` for stdin).
        files: Vec<PathBuf>,
        /// Treat every line of the input as a separate entry.
        #[arg(long)]
        lines: bool,
    },
    /// Print the current signed checkpoint.
    Head {
        /// Log directory.
        dir: PathBuf,
        #[command(flatten)]
        key: KeyFile,
    },
    /// Write entry INDEX to stdout.
    Get {
        /// Log directory.
        dir: PathBuf,
        /// Entry index.
        index: u64,
    },
    /// Print an inclusion proof for entry INDEX.
    ProveInclusion {
        /// Log directory.
        dir: PathBuf,
        /// Entry index.
        index: u64,
        /// Tree size to prove against [default: current size].
        #[arg(long)]
        size: Option<u64>,
    },
    /// Print a consistency proof from tree size OLD to a newer size.
    ProveConsistency {
        /// Log directory.
        dir: PathBuf,
        /// Older tree size.
        old: u64,
        /// Newer tree size [default: current size].
        #[arg(long)]
        new: Option<u64>,
    },
    /// Export the log to directory OUT as static files in the C2SP
    /// tlog-tiles layout, for any web server to serve. Repeat the command to
    /// publish new entries.
    Export {
        /// Log directory.
        dir: PathBuf,
        /// Directory to export to (created if missing).
        out: PathBuf,
        /// Export only the first SIZE entries [default: all].
        #[arg(long)]
        size: Option<u64>,
        #[command(flatten)]
        key: KeyFile,
    },
    /// Verify checkpoints, proofs and tiles without access to the log.
    #[command(subcommand)]
    Verify(VerifyCmd),
    /// Recompute every hash in the log from its entries and compare.
    Check {
        /// Log directory.
        dir: PathBuf,
    },
}

#[derive(Args)]
struct KeyFile {
    /// Private key file [default: DIR/signing.key].
    #[arg(long)]
    key_file: Option<PathBuf>,
}

#[derive(Args)]
struct VerifierArg {
    /// File containing the log's verifier key (`name+hash+base64`).
    #[arg(long, value_name = "FILE", required_unless_present = "policy")]
    vkey_file: Option<PathBuf>,
    /// Expected checkpoint origin [default: the verifier key's name; with
    /// only --policy, the name of the log key that signed the checkpoint].
    #[arg(long)]
    origin: Option<String>,
    /// Require a cosignature from this witness. VKEY is a witness verifier
    /// key (`name+hash+base64`, signature type 0x04; Ed25519 type 0x01
    /// keys are converted). Repeat for several witnesses.
    #[arg(long = "witness-key", value_name = "VKEY", conflicts_with = "policy")]
    witness_keys: Vec<String>,
    /// How many of the --witness-key witnesses must cosign [default: all].
    #[arg(
        long,
        value_name = "N",
        requires = "witness_keys",
        conflicts_with = "policy"
    )]
    witness_threshold: Option<usize>,
    /// C2SP tlog-policy file: the logs to trust and the witness
    /// cosignatures their checkpoints need. Combines with --vkey-file.
    #[arg(long, value_name = "FILE")]
    policy: Option<PathBuf>,
}

#[derive(Subcommand)]
enum VerifyCmd {
    /// Verify a signed checkpoint.
    Checkpoint {
        #[command(flatten)]
        v: VerifierArg,
        /// Signed checkpoint file.
        checkpoint: PathBuf,
    },
    /// Verify that ENTRY (file or `-`) is included under a signed checkpoint.
    Inclusion {
        #[command(flatten)]
        v: VerifierArg,
        /// Signed checkpoint file.
        #[arg(long)]
        checkpoint: PathBuf,
        /// Inclusion proof file.
        #[arg(long)]
        proof: PathBuf,
        /// The entry contents (`-` for stdin).
        entry: PathBuf,
    },
    /// Verify that a newer signed checkpoint extends an older one.
    Consistency {
        #[command(flatten)]
        v: VerifierArg,
        /// Older signed checkpoint file.
        #[arg(long)]
        old: PathBuf,
        /// Newer signed checkpoint file.
        #[arg(long)]
        new: PathBuf,
        /// Consistency proof file.
        #[arg(long)]
        proof: PathBuf,
    },
    /// Verify a directory in the C2SP tlog-tiles layout against a signed
    /// checkpoint: every hash and every entry, with inclusion proofs.
    Tiles {
        #[command(flatten)]
        v: VerifierArg,
        /// Signed checkpoint file [default: DIR/checkpoint].
        #[arg(long)]
        checkpoint: Option<PathBuf>,
        /// Directory that holds `checkpoint` and `tile`.
        dir: PathBuf,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tlog: {e}");
            ExitCode::FAILURE
        }
    }
}

type CliResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn read_input(p: &Path) -> io::Result<Vec<u8>> {
    if p == Path::new("-") {
        let mut v = Vec::new();
        io::stdin().lock().read_to_end(&mut v)?;
        Ok(v)
    } else {
        fs::read(p)
    }
}

fn read_text(p: &Path) -> CliResult<String> {
    String::from_utf8(read_input(p)?).map_err(|_| format!("{}: not UTF-8", p.display()).into())
}

fn write_private(path: &Path, contents: &str) -> io::Result<()> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(contents.as_bytes())?;
    f.sync_all()
}

impl KeyFile {
    fn path(&self, dir: &Path) -> PathBuf {
        let default = || dir.join(SIGNING_KEY);
        self.key_file.clone().unwrap_or_else(default)
    }
}

fn load_signer(dir: &Path, key: &KeyFile) -> CliResult<Signer> {
    let path = key.path(dir);
    let s = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Signer::from_skey(s.trim())?)
}

/// Refuses to export to a directory that contains `private`, because all of
/// that directory will be public.
fn check_not_inside(private: &Path, out: &Path) -> CliResult {
    // If `out` does not exist yet, it contains nothing.
    if let Ok(real) = out.canonicalize()
        && private.canonicalize()?.starts_with(real)
    {
        return Err(format!(
            "{} contains {}, which must not be published",
            out.display(),
            private.display()
        )
        .into());
    }
    Ok(())
}

/// Parses a --witness-key value. Some witnesses (such as the Armored
/// Witness) publish Ed25519 vkeys of type 0x01 for their cosignature keys;
/// those are converted, as the Go `transparency-dev/formats` package does.
fn witness_key(vkey: &str) -> CliResult<Verifier> {
    let v = Verifier::from_vkey(vkey).map_err(|e| format!("--witness-key {vkey}: {e}"))?;
    Ok(match v.signature_type() {
        SignatureType::Ed25519 => Verifier::new_cosignature(v.name(), *v.public_key())?,
        _ => v,
    })
}

/// A policy built from the command line, and the expected origin.
struct Checker {
    policy: Policy,
    origin: Option<String>,
}

impl Checker {
    fn load(v: &VerifierArg) -> CliResult<Checker> {
        let mut logs = Vec::new();
        let mut origin = v.origin.clone();
        if let Some(path) = &v.vkey_file {
            let s = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let log =
                Verifier::from_vkey(s.trim()).map_err(|e| format!("{}: {e}", path.display()))?;
            if log.signature_type() != SignatureType::Ed25519 {
                return Err(format!(
                    "{}: not an Ed25519 log key (pass witness keys with --witness-key)",
                    path.display()
                )
                .into());
            }
            origin.get_or_insert_with(|| log.name().to_owned());
            logs.push(log);
        }
        let quorum = if let Some(path) = &v.policy {
            let p = Policy::parse(fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            for log in p.logs() {
                if !logs.contains(log) {
                    logs.push(log.clone());
                }
            }
            p.quorum().clone()
        } else if v.witness_keys.is_empty() {
            Quorum::None
        } else {
            let witnesses = v
                .witness_keys
                .iter()
                .map(|k| witness_key(k))
                .collect::<CliResult<Vec<_>>>()?;
            let n = witnesses.len();
            let k = v.witness_threshold.unwrap_or(n);
            if !(1..=n).contains(&k) {
                return Err(format!("--witness-threshold must be between 1 and {n}").into());
            }
            Quorum::at_least(k, witnesses)
        };
        if logs.is_empty() {
            return Err("the policy lists no logs; pass the log's key with --vkey-file".into());
        }
        Ok(Checker {
            policy: Policy::new(logs, quorum)?,
            origin,
        })
    }

    /// Reads and verifies a signed checkpoint file.
    fn open(&self, path: &Path) -> CliResult<SignedCheckpoint> {
        self.check(read_text(path)?.as_bytes(), path)
    }

    /// Verifies a signed checkpoint that was read from `path`.
    fn check(&self, note: &[u8], path: &Path) -> CliResult<SignedCheckpoint> {
        self.policy
            .open_checkpoint(note, self.origin.as_deref())
            .map_err(|e| format!("{}: {e}", path.display()).into())
    }
}

/// Formats seconds since the Unix epoch in UTC, e.g. `2024-10-23T15:48:23Z`.
fn utc(ts: u64) -> String {
    let (days, secs) = (ts / 86400, ts % 86400);
    // Howard Hinnant's civil_from_days, for days since 1970-01-01.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

fn open_log(dir: &Path) -> CliResult<Log<FileStorage>> {
    let s = FileStorage::open(dir)?;
    let r = s.recovery();
    if !r.is_clean() {
        eprintln!(
            "tlog: recovered from an interrupted append: discarded {} entry bytes, {} hash bytes{}",
            r.discarded_entry_bytes,
            r.discarded_hash_bytes,
            if r.removed_stale_head {
                ", stale HEAD.tmp"
            } else {
                ""
            }
        );
    }
    Ok(Log::new(s))
}

fn run(cli: Cli) -> CliResult {
    match cli.cmd {
        Cmd::Init {
            dir,
            origin,
            key_file,
        } => {
            let signer = Signer::generate(&origin)?;
            FileStorage::create(&dir)?;
            let key_path = key_file.unwrap_or_else(|| dir.join(SIGNING_KEY));
            write_private(&key_path, &format!("{}\n", signer.to_skey()))
                .map_err(|e| format!("{}: {e}", key_path.display()))?;
            let vkey = signer.verifier().to_vkey();
            fs::write(dir.join(VERIFIER_KEY), format!("{vkey}\n"))?;
            println!("initialised empty log in {}", dir.display());
            println!("private key: {}", key_path.display());
            println!("verifier key: {vkey}");
        }
        Cmd::Append { dir, files, lines } => {
            let mut inputs = Vec::new();
            if files.is_empty() {
                inputs.push(read_input(Path::new("-"))?);
            }
            for f in &files {
                inputs.push(read_input(f).map_err(|e| format!("{}: {e}", f.display()))?);
            }
            let entries: Vec<Vec<u8>> = if lines {
                inputs
                    .iter()
                    .flat_map(|buf| {
                        let buf = buf.strip_suffix(b"\n").unwrap_or(buf);
                        buf.split(|&b| b == b'\n').map(<[u8]>::to_vec)
                    })
                    .collect()
            } else {
                inputs
            };
            let mut log = open_log(&dir)?;
            let range = log.append_batch(&entries)?;
            let mut out = io::stdout().lock();
            for (i, e) in range.clone().zip(&entries) {
                writeln!(out, "{i} {}", leaf_hash(e))?;
            }
            eprintln!(
                "appended {} entries; tree size is now {}",
                entries.len(),
                range.end
            );
            let too_large = |(_, e): &(u64, &Vec<u8>)| e.len() > MAX_BUNDLE_ENTRY_SIZE;
            if let Some((i, e)) = range.zip(&entries).find(too_large) {
                eprintln!(
                    "note: entry {i} is {} bytes, which is too large for tiles: \
                     `tlog export` can only export the first {i} entries",
                    e.len()
                );
            }
        }
        Cmd::Head { dir, key } => {
            let signer = load_signer(&dir, &key)?;
            let log = open_log(&dir)?;
            print!("{}", log.checkpoint(signer.name())?.sign(&[&signer])?);
        }
        Cmd::Get { dir, index } => {
            let log = open_log(&dir)?;
            io::stdout().lock().write_all(&log.entry(index)?)?;
        }
        Cmd::ProveInclusion { dir, index, size } => {
            let log = open_log(&dir)?;
            let size = size.unwrap_or(log.size());
            print!("{}", log.inclusion_proof(index, size)?.to_text());
        }
        Cmd::ProveConsistency { dir, old, new } => {
            let log = open_log(&dir)?;
            let new = new.unwrap_or(log.size());
            print!("{}", log.consistency_proof(old, new)?.to_text());
        }
        Cmd::Export {
            dir,
            out,
            size,
            key,
        } => {
            let signer = load_signer(&dir, &key)?;
            check_not_inside(&dir, &out)?;
            check_not_inside(&key.path(&dir), &out)?;
            let log = open_log(&dir)?;
            let mut checkpoint = log.checkpoint(signer.name())?;
            if let Some(size) = size {
                checkpoint.root = log.root_at(size)?;
                checkpoint.size = size;
            }
            let note = checkpoint.sign(&[&signer])?;
            let done = tiles::export(&log, &out, &note, &signer.verifier())?;
            println!(
                "exported {} at size {} to {}: {} tiles written, {} outdated ones deleted",
                checkpoint.origin,
                checkpoint.size,
                out.display(),
                done.written,
                done.deleted
            );
        }
        Cmd::Verify(v) => verify(v)?,
        Cmd::Check { dir } => {
            let log = open_log(&dir)?;
            log.verify_storage()?;
            println!(
                "ok: {} entries, root {}",
                log.size(),
                log.root()?.to_base64()
            );
        }
    }
    Ok(())
}

fn verify(cmd: VerifyCmd) -> CliResult {
    match cmd {
        VerifyCmd::Checkpoint { v, checkpoint } => {
            let sc = Checker::load(&v)?.open(&checkpoint)?;
            println!(
                "ok: checkpoint for {} at size {}, root {}",
                sc.checkpoint.origin,
                sc.checkpoint.size,
                sc.checkpoint.root.to_base64()
            );
            for s in &sc.note.verified {
                if let Some(ts) = s.timestamp {
                    println!("cosigned by {} at {}", s.name, utc(ts));
                }
            }
        }
        VerifyCmd::Inclusion {
            v,
            checkpoint,
            proof,
            entry,
        } => {
            let cp = Checker::load(&v)?.open(&checkpoint)?.checkpoint;
            let p = InclusionProof::from_text(&read_text(&proof)?)?;
            if p.size != cp.size {
                return Err(Error::Verification(format!(
                    "proof is for tree size {}, checkpoint is for size {}",
                    p.size, cp.size
                ))
                .into());
            }
            let leaf = leaf_hash(&read_input(&entry)?);
            p.verify(&leaf, &cp.root)?;
            println!(
                "ok: entry {} is at index {} in {} (tree size {})",
                leaf, p.index, cp.origin, cp.size
            );
        }
        VerifyCmd::Consistency { v, old, new, proof } => {
            let checker = Checker::load(&v)?;
            let old = checker.open(&old)?.checkpoint;
            let new = checker.open(&new)?.checkpoint;
            if old.origin != new.origin {
                return Err(Error::Verification(format!(
                    "checkpoints are from different logs: {} and {}",
                    old.origin, new.origin
                ))
                .into());
            }
            let p = ConsistencyProof::from_text(&read_text(&proof)?)?;
            if p.old != old.size || p.new != new.size {
                return Err(Error::Verification(format!(
                    "proof is for sizes {} -> {}, checkpoints are {} -> {}",
                    p.old, p.new, old.size, new.size
                ))
                .into());
            }
            p.verify(&old.root, &new.root)?;
            println!(
                "ok: tree size {} is a prefix of tree size {} in {}",
                old.size, new.size, old.origin
            );
        }
        VerifyCmd::Tiles { v, checkpoint, dir } => {
            let checker = Checker::load(&v)?;
            let cp = match checkpoint {
                Some(path) => checker.open(&path)?,
                None => {
                    let note = tiles::read_checkpoint(&dir)?
                        .ok_or_else(|| format!("{} has no checkpoint", dir.display()))?;
                    checker.check(&note, &dir.join("checkpoint"))?
                }
            }
            .checkpoint;
            let done = TileReader::open(&dir, &cp)?.verify()?;
            println!(
                "ok: {} at size {}, root {}",
                cp.origin,
                cp.size,
                cp.root.to_base64()
            );
            println!(
                "checked {} hash tiles, {} entry bundles and {} inclusion proofs",
                done.hash_tiles, done.bundles, done.entries
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::utc;

    /// Expected values from Python's `datetime`.
    #[test]
    fn utc_times() {
        for (ts, want) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_729_698_503, "2024-10-23T15:48:23Z"),
            (4_107_455_999, "2100-02-27T23:59:59Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
            (253_402_300_799, "9999-12-31T23:59:59Z"),
            ((1 << 63) - 1, "292277026596-12-04T15:30:07Z"),
        ] {
            assert_eq!(utc(ts), want);
        }
    }
}
