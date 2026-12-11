//! `tlog`: command-line front end for `tlog_rs`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use tlog_rs::checkpoint::open_checkpoint;
use tlog_rs::hash::leaf_hash;
use tlog_rs::note::{Signer, Verifier};
use tlog_rs::proof::{ConsistencyProof, InclusionProof};
use tlog_rs::storage::FileStorage;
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
    /// Verify checkpoints and proofs without access to the log.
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
    #[arg(long)]
    vkey_file: PathBuf,
    /// Expected checkpoint origin [default: the verifier key's name].
    #[arg(long)]
    origin: Option<String>,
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

fn load_signer(dir: &Path, key: &KeyFile) -> CliResult<Signer> {
    let path = key
        .key_file
        .clone()
        .unwrap_or_else(|| dir.join(SIGNING_KEY));
    let s = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Signer::from_skey(s.trim())?)
}

fn load_verifier(v: &VerifierArg) -> CliResult<(Verifier, String)> {
    let s =
        fs::read_to_string(&v.vkey_file).map_err(|e| format!("{}: {e}", v.vkey_file.display()))?;
    let verifier = Verifier::from_vkey(s.trim())?;
    let origin = v
        .origin
        .clone()
        .unwrap_or_else(|| verifier.name().to_owned());
    Ok((verifier, origin))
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
            let (verifier, origin) = load_verifier(&v)?;
            let msg = read_text(&checkpoint)?;
            let sc = open_checkpoint(msg.as_bytes(), &[verifier], Some(&origin))?;
            println!(
                "ok: checkpoint for {} at size {}, root {}",
                sc.checkpoint.origin,
                sc.checkpoint.size,
                sc.checkpoint.root.to_base64()
            );
        }
        VerifyCmd::Inclusion {
            v,
            checkpoint,
            proof,
            entry,
        } => {
            let (verifier, origin) = load_verifier(&v)?;
            let cp = open_checkpoint(
                read_text(&checkpoint)?.as_bytes(),
                &[verifier],
                Some(&origin),
            )?
            .checkpoint;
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
            let (verifier, origin) = load_verifier(&v)?;
            let vs = [verifier];
            let old = open_checkpoint(read_text(&old)?.as_bytes(), &vs, Some(&origin))?.checkpoint;
            let new = open_checkpoint(read_text(&new)?.as_bytes(), &vs, Some(&origin))?.checkpoint;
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
    }
    Ok(())
}
