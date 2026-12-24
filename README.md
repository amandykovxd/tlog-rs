# tlog-rs

[![CI](https://github.com/qoima-wallet/tlog-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/qoima-wallet/tlog-rs/actions/workflows/ci.yml)

A small, single-node **transparency log** in Rust: an append-only Merkle
tree with RFC 6962 hashing, inclusion and consistency proofs,
Ed25519-signed checkpoints in the C2SP format (the format the Go checksum database
serves), verification of witness cosignatures on those checkpoints, and
export to static files that any web server can host.

It is a learning-scale implementation, written to understand (and show)
how the pieces of a transparency log fit together: the tree arithmetic,
the proof algorithms, the signed tree head, and crash-safe storage. It is
**not** a replacement for production systems such as Trillian, Tessera or
Sigsum (see [comparison](#comparison)).

## Why

A tamper-evident log lets a writer prove two things to anyone holding a
small signed checkpoint `(size, root hash)`:

* **inclusion** — entry *e* is at index *i* of the tree of that size, and
* **consistency** — the tree of size *m* is a prefix of the tree of size
  *n*, i.e. nothing that was logged was later changed or removed.

Both proofs are `O(log n)` hashes. Clients that gossip checkpoints can
therefore detect a log that shows different histories to different
people (a *split view*), which is the property Certificate Transparency
and the Go module checksum database rely on.

## What is implemented

| Piece | Status | Spec |
|---|---|---|
| Leaf / node hashing | done | RFC 6962 §2.1 (unchanged in RFC 9162 §2.1.1) |
| Inclusion proof generation | done | RFC 6962 §2.1.1 `PATH` |
| Inclusion proof verification | done | RFC 9162 §2.1.3.2 |
| Consistency proof generation | done | RFC 6962 §2.1.2 `PROOF`/`SUBPROOF` |
| Consistency proof verification | done | RFC 9162 §2.1.4.2 |
| Signed notes (Ed25519) | done | C2SP `signed-note` |
| Checkpoints | done | C2SP `tlog-checkpoint` |
| Witness cosignatures: verifying and making them (Ed25519, type `0x04`) | done | C2SP `tlog-cosignature` |
| Witness policies: logs plus a k-of-n quorum of witnesses, policy files | done | C2SP `tlog-policy` |
| In-memory storage | done | |
| Crash-safe file storage | done | own format, see [storage](#storage) |
| Static tiles: exporting a log to files that any web server can host, and verifying such files | done | C2SP `tlog-tiles` |
| CLI (`tlog`) | done | |
| HTTP server | **not implemented** (planned, see issues) | |
| RFC 9162 wire formats (TLS structs, `get-sth` JSON, SCTs) | **not implemented** | |
| Running a witness (consistency checks, state, the `tlog-witness` HTTP API) | **not implemented** | C2SP `tlog-witness` |
| ML-DSA-44 cosignatures (type `0x06`), subtree cosignatures | **not implemented** | C2SP `tlog-cosignature` |
| Other note signature types (ECDSA, RFC 6962 tree heads) | **not implemented** (they are reported as unverified, as the spec requires) | |

### Compatibility, measured rather than claimed

* **Hashes and proofs** are checked against all 196 JSON verification
  probes from [`transparency-dev/merkle`](https://github.com/transparency-dev/merkle/tree/main/testdata)
  and its RFC 6962 reference roots/node hashes; for every happy-path probe
  our *generated* proof is byte-identical to the reference proof
  (`tests/vectors.rs`). One probe cannot be expressed in this API and is
  listed explicitly in the test (Go accepts non-32-byte "roots" when the
  two sizes are equal; our `Hash` type is exactly 32 bytes).
* **Signed notes** reproduce the Go `golang.org/x/mod/sumdb/note` test
  vectors byte for byte, and a real checkpoint fetched from
  `sum.golang.org` verifies with the public key embedded in the Go
  toolchain (`src/checkpoint.rs`, test `interop_sum_golang_org`).
* **Witness cosignatures** verify on two real checkpoints cosigned by
  witnesses this project does not run (`tests/data/witness/`): one from
  the age keyserver's log (`keyserver.geomys.org`), checked against the
  C2SP policy its client ships (two of three witnesses), and one from an
  Armored Witness firmware log. Neither C2SP nor the Go and sigsum
  implementations publish cosignature test vectors with known keys, so
  the known-answer vectors in `src/note.rs` were computed independently
  with Python's `cryptography` package; the signed message also matches
  the C2SP example and sigsum-go's `TestToCosignedData` vector.
* **Static tiles** are checked in CI by the client and the integrity
  checker (`fsck`) of [Tessera](https://github.com/transparency-dev/tessera)
  v1.0.4 (`conformance/`), which read exported logs from a static HTTP
  file server. The tree sizes are 1, 2, 255, 256, 257, 511, 512, 513,
  65535, 65536, 65537 and 256257. To show that this check can fail, it has
  to reject a flipped bit and a wrong file name in each kind of file. In
  the other direction, a log that Tessera wrote verifies here, and
  exporting the same entries gives the same files byte for byte
  (`tests/tiles.rs`).

## Design

```mermaid
flowchart LR
    subgraph writer["writer (tlog append)"]
        E[entries] -->|"SHA-256(0x00 ‖ e)"| L[leaf hashes]
        L -->|"SHA-256(0x01 ‖ l ‖ r)"| T[complete-subtree hashes]
    end
    subgraph disk["log directory"]
        ED[(entries.dat)]
        ID[(index.dat)]
        HD[(hashes.dat)]
        HEAD[(HEAD: size + root)]
    end
    E -->|1. append + fsync| ED
    E -->|"2. offsets: append + fsync"| ID
    T -->|3. append + fsync| HD
    T -->|"4. write HEAD.tmp, fsync, rename, fsync dir"| HEAD
    HD --> P["proof generation<br/>O(log² n) hash reads"]
    HEAD --> C["checkpoint<br/>origin / size / root"]
    C -->|Ed25519 signed note| V((verifiers))
    P --> V
```

### Tree arithmetic

Only hashes of *complete* subtrees (power-of-two sized, aligned) are
stored — each exactly once, in the order in which they become computable
while appending. This is the layout of Go's `sumdb/tlog`
(`StoredHashIndex`): appending leaf `n` adds its leaf hash plus one hash
for every subtree it completes, so the hash file is itself append-only
and a tree of `n` leaves has `2n − popcount(n)` stored hashes. Any other
subtree hash (`MTH(D[a:b])` for ragged right edges) is assembled from at
most `log₂ n` stored hashes, so proofs need no extra index.

### Storage

`FileStorage` keeps four files and a lock:

| file | contents |
|---|---|
| `entries.dat` | `TLOGENT1`, then records `len:u32be ‖ crc32:u32be ‖ data` |
| `index.dat` | `TLOGIDX1`, then one 16-byte slot per entry: `offset:u64be ‖ len:u32be ‖ crc32:u32be` (the CRC covers the entry number, offset and length) |
| `hashes.dat` | `TLOGHSH1`, then 32-byte stored hashes in append order |
| `HEAD` | `tlog-rs head v1\n<size>\n<root hex>\n` — the commit record |
| `LOCK` | exclusive advisory lock (`File::try_lock`) |

An append writes the records, flushes, writes their index slots,
flushes, writes the hashes, flushes, then atomically replaces `HEAD`
(write temp file, flush, `rename`, flush the directory). `File::sync_all`
is `fsync` on Linux and `F_FULLFSYNC` on macOS. `HEAD` is the single
source of truth for the committed size: on open, anything past it in the
data files belongs to an append that never committed and is truncated;
anything *missing or wrong* below it in `entries.dat` or `hashes.dat` is
reported as corruption and never silently repaired.

`index.dat` only records where each entry starts, so it is treated as a
cache of `entries.dat`. On open the last committed slot is checked
against the record it points to (slot CRC, length, record CRC); the rest
of `entries.dat` is not read. If the index is missing, short, has a bad
header or its last slot fails that check, the missing slots are rebuilt
by scanning `entries.dat` (checking every record's CRC on the way). Logs
created before `index.dat` existed are upgraded this way on their first
open, without any other change. Every entry read checks its slot and its
record, so a damaged slot further down makes that read fail with a
corruption error instead of returning the wrong bytes; delete
`index.dat` and reopen to rebuild it.

On open the root in `HEAD` is recomputed from `hashes.dat`. `tlog check`
reads every entry (so it checks every slot and record CRC) and
recomputes every hash from the entries.

A batch of entries is one commit (five full flushes), so throughput
comes from batching.

## Usage

Build: `cargo build --release` (binary: `target/release/tlog`). The
transcript below was produced by running these commands.

```console
$ tlog init mylog --origin example.com/mylog
initialised empty log in mylog
private key: mylog/signing.key
verifier key: example.com/mylog+217dd9b7+AeQuOUDRG5bfvUTE33xQDGpkCz0gvOAPOvXu3Hg4Fm78
$ printf 'alpha\nbravo\ncharlie\n' | tlog append mylog --lines
0 2a158d8afd48e3f88cb4195dfdb2a9e4817d95fa57fd34440d93f9aae5c4f82b
1 798e6a07734241cb4ee9e30a512d3ac722a5fde3cbf9340755301d2715fd7810
2 f931962f0917c346d447293c07b687ae1609f7003f8a44a06a75c4145b1e1929
appended 3 entries; tree size is now 3
$ tlog head mylog | tee cp3.txt
example.com/mylog
3
1BhuPAWmIM5hOX6Di/vXbm8n5tfaoTxZ64Ko4JRgjhw=

— example.com/mylog IX3Zt5O+Glbnrth+AssxlGOowaF4RErlfUaKLZbq2FrfMriQTujCLVmXqyfKECoqWZy243tDadjhGWIk4APqPecx1Q8=
$ printf delta | tlog append mylog
3 5c7117fb9edb0cec387257891105da6a6616722af247083e2d6eda671529cdc5
appended 1 entries; tree size is now 4
$ tlog head mylog > cp4.txt
$ tlog prove-inclusion mylog 1 | tee incl.txt
tlog-rs inclusion proof v1
index 1
size 4
KhWNiv1I4/iMtBld/bKp5IF9lfpX/TREDZP5quXE+Cs=
lJ1E3NYyvZD++G8zwhj2H1npiA+6NPoQu9ic3HBNg2A=
$ printf bravo | tlog verify inclusion --vkey-file mylog/verifier.key --checkpoint cp4.txt --proof incl.txt -
ok: entry 798e6a07734241cb4ee9e30a512d3ac722a5fde3cbf9340755301d2715fd7810 is at index 1 in example.com/mylog (tree size 4)
$ printf bravO | tlog verify inclusion --vkey-file mylog/verifier.key --checkpoint cp4.txt --proof incl.txt -
tlog: verification failed: inclusion proof yields root 481c7d3e0b1892e4b1473611d09afa441127d5e7771bc923cfc1d0a5ebdbf102, expected e872bf22aae12fbbdc419c9a6b42ee30943539d08c5de1297abc4f847d3c1644
(exit status 1)
$ tlog prove-consistency mylog 3 > cons.txt
$ tlog verify consistency --vkey-file mylog/verifier.key --old cp3.txt --new cp4.txt --proof cons.txt
ok: tree size 3 is a prefix of tree size 4 in example.com/mylog
$ tlog check mylog
ok: 4 entries, root 6HK/IqrhL7vcQZyaa0LuMJQ1OdCMXeEperxPhH08FkQ=
```

The `verify` commands can also require witness cosignatures, either with
`--witness-key VKEY` (repeatable; `--witness-threshold N` asks for N of
them instead of all) or with a C2SP `tlog-policy` file (`--policy`).
With the real cosigned checkpoint in `tests/data/witness/`, whose policy
asks for two of three witnesses (again output from a real run):

```console
$ cd tests/data/witness
$ tlog verify checkpoint --policy keyserver.geomys.org-policy.txt keyserver.geomys.org-checkpoint.txt
ok: checkpoint for keyserver.geomys.org at size 87, root PJRZgsszG57OUlQNR9MbZwOTAHJiDSuXeGfMp6F5O2Y=
cosigned by witness.navigli.sunlight.geomys.org at 2026-12-21T12:17:40Z
cosigned by transparency.dev/DEV:witness-little-garden at 2026-12-21T12:17:40Z
$ tlog verify checkpoint --policy <(sed 's/public 2/public all/' keyserver.geomys.org-policy.txt) keyserver.geomys.org-checkpoint.txt
tlog: keyserver.geomys.org-checkpoint.txt: verification failed: witness cosignatures do not satisfy the policy (verified: witness.navigli.sunlight.geomys.org, transparency.dev/DEV:witness-little-garden)
(exit status 1)
$ tlog verify checkpoint --vkey-file <(echo keyserver.geomys.org+16b31509+ARLJ+pmTj78HzTeBj04V+LVfB+GFAQyrg54CRIju7Nn8) --witness-key witness.navigli.sunlight.geomys.org+a3e00fe2+BNy/co4C1Hn1p+INwJrfUlgz7W55dSZReusH/GhUhJ/G keyserver.geomys.org-checkpoint.txt
ok: checkpoint for keyserver.geomys.org at size 87, root PJRZgsszG57OUlQNR9MbZwOTAHJiDSuXeGfMp6F5O2Y=
cosigned by witness.navigli.sunlight.geomys.org at 2026-12-21T12:17:40Z
```

The CLI does not cosign; the library does (below).

### Static tiles

`tlog export` writes the log to a directory in the C2SP
[`tlog-tiles`](https://c2sp.org/tlog-tiles) layout: the signed
checkpoint, the hashes of the tree in tiles of 256, and the entries in
bundles of 256. Any web server can host these files, and existing tile
clients can read them. Continuing with the log from above:

```console
$ tlog export mylog public
exported example.com/mylog at size 4 to public: 2 tiles written, 0 outdated ones deleted
$ seq 1000 | tlog append mylog --lines > /dev/null
appended 1000 entries; tree size is now 1004
$ tlog export mylog public
exported example.com/mylog at size 1004 to public: 9 tiles written, 2 outdated ones deleted
$ find public -type f | sort
public/LOCK
public/checkpoint
public/tile/0/000
public/tile/0/001
public/tile/0/002
public/tile/0/003.p/236
public/tile/1/000.p/3
public/tile/entries/000
public/tile/entries/001
public/tile/entries/002
public/tile/entries/003.p/236
$ tlog verify tiles --vkey-file mylog/verifier.key public
ok: example.com/mylog at size 1004, root J+mkdKSFOdXLU08m0l5VNIuVhuFBxJlVfjlWpmu6RL8=
checked 5 hash tiles, 4 entry bundles and 1004 inclusion proofs
```

`tlog verify tiles` does not trust the directory. It recomputes the root
hash from the tiles, compares every hash and entry, and checks an
inclusion proof for each entry that it builds from the tiles alone. To
check that nothing has been changed or removed since you saved an older
checkpoint, verify the directory a second time with
`--checkpoint old-checkpoint`.

Other software can check it too. This is Tessera's `fsck`, while
`python3 -m http.server --bind 127.0.0.1 --directory public 8080` runs:

```console
$ go run github.com/transparency-dev/tessera/cmd/fsck@v1.0.4 --ui=false --N=8 --storage_url=http://localhost:8080/ --public_key=mylog/verifier.key
I1222 20:51:35.017461    9994 fsck.go:91] Fsck: checking log of size 1004
I1222 20:51:35.022229    9994 fsck.go:161] Successfully fsck'd log with size 1004 and root J+mkdKSFOdXLU08m0l5VNIuVhuFBxJlVfjlWpmu6RL8= (27e9a474a48539d5cb534f26d25e55348b9586e141c499557e3956a66bba44bf)
```

* **Repeated exports** write only the new tiles and never change a file
  that exists. They refuse to replace a checkpoint that is newer, or that
  belongs to another log or key.
* **Crashes and concurrent readers.** The checkpoint is replaced
  atomically, after all the tiles it needs are on disk. After a crash, the
  next export continues where the last one stopped. If you copy the
  directory to another machine, do it while no export is running: `tile/`
  first, then `checkpoint`, and only then delete old files there.
* **Partial tiles.** The last tile of a level usually has fewer than 256
  items, and its name says how many (`003.p/236`). It is kept until the
  complete tile has been published and then deleted, which the
  specification allows: clients with an older checkpoint can read the
  complete tile instead. Export a checkpoint before you hand it out: a directory
  has no partial tiles for checkpoints that were never exported to it.
* **Large entries.** The format has 16 bits for the length of an entry,
  so a log can only be exported up to the first entry over 65,535 bytes.
  The export fails and names that entry, and `--size` exports the tree
  before it. `tlog append` accepts such entries, but prints a note.
* **Serving.** `checkpoint` needs
  `Content-Type: text/plain; charset=utf-8` and should be cached for a few
  seconds at most. Files under `tile/` are `application/octet-stream` and
  never change, so they can be cached for long. Redirects are not allowed.
  `LOCK` is not part of the layout and need not be served.
* **Repairs.** An export reads only a small part of the older files again;
  `tlog verify tiles` reads all of them. To restore missing files, delete
  `checkpoint` and export again. Files with wrong contents are reported,
  never overwritten, so delete them first.

### Library

```rust
use std::time::{SystemTime, UNIX_EPOCH};
use tlog_rs::{Log, hash::leaf_hash, storage::FileStorage};
use tlog_rs::note::{Cosigner, Signer};
use tlog_rs::policy::{Policy, Quorum};
use tlog_rs::tiles::{self, TileReader};

let mut log = Log::new(FileStorage::create("my-log")?);
log.append_batch(&[b"alpha".as_slice(), b"bravo", b"charlie"])?;

let root = log.root()?;
let proof = log.inclusion_proof(1, log.size())?;
proof.verify(&leaf_hash(b"bravo"), &root)?;

let signer = Signer::generate("example.com/mylog")?;
let checkpoint = log.checkpoint(signer.name())?;
let note = checkpoint.sign(&[&signer])?;

// A witness that has checked this checkpoint is consistent with the last
// one it cosigned (not shown) adds its cosignature.
let witness = Cosigner::generate("witness.example/w1")?;
let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
let cosigned = note + &checkpoint.cosign(&witness, now)?;

// Clients that require the cosignature. Policies can also ask for k of n
// witnesses (Quorum::at_least) or come from a C2SP tlog-policy file.
let policy = Policy::new(vec![signer.verifier()], Quorum::Witness(witness.verifier()))?;
let verified = policy.open_checkpoint(cosigned.as_bytes(), None)?.checkpoint;

// Publish the log as static files, with the cosigned checkpoint, and
// verify all of them.
tiles::export(&log, "public", &cosigned, &signer.verifier())?;
TileReader::open("public", &verified)?.verify()?;
```

The default feature is `cli`; use `default-features = false` for the
library alone (dependencies: `sha2`,
`ed25519-dalek`, `base64`, `crc32fast`, `getrandom`, `thiserror`).

### Proof text format

Proofs are exchanged in a small line-based format specific to this
project (not a standard):

```
tlog-rs inclusion proof v1
index <decimal>
size <decimal>
<base64 hash, one per line, leaf first>
```

Consistency proofs use `tlog-rs consistency proof v1` with `old`/`new`
lines. Parsers are strict (no leading zeros, exactly 32-byte hashes, at
most 128 hashes, trailing newline required). They are not fuzzed yet
(see issues).

## Threat model

**What the log gives you.** If you hold a checkpoint signed by the log key
and the log later gives you a valid consistency proof to a newer signed
checkpoint, then the older tree is an exact prefix of the newer one. If
two parties hold signed checkpoints of the same size with different roots,
or a pair for which no consistency proof exists, that pair is
cryptographic evidence that the log operator equivocated. An inclusion
proof against a checkpoint shows the entry is committed to by that
signature.

**What it does not give you.**

* **Split-view protection needs witnesses (or gossip).** The log signs
  whatever it likes; a malicious operator can show different, internally
  consistent trees to different clients. Clients can require cosignatures
  from independent witnesses (`--witness-key`, `--policy`,
  `tlog_rs::policy`): an honest witness only cosigns a checkpoint that is
  consistent with the last one it cosigned for that log, so a split view
  then needs enough witnesses to misbehave as well. This project only
  verifies and makes cosignatures; it does not run a witness or submit
  checkpoints to one (C2SP `tlog-witness`), so a log built with it needs
  external witnesses and something that collects their cosignatures.
* **Cosignature timestamps are not checked.** They are reported (and
  printed by `tlog verify checkpoint`), but an old cosigned checkpoint
  still verifies; a client that wants fresh checkpoints must compare the
  timestamps with its clock itself.
* **Key compromise.** Whoever holds `signing.key` can sign any history.
  `tlog init` writes the key next to the log with mode `0600` for
  convenience; real deployments keep it elsewhere (`--key-file`), ideally
  in an HSM, which this project does not support.
* **Availability and censorship.** Nothing stops the operator from
  refusing to log an entry or from deleting the log.
* **Entry semantics.** The log proves *that* bytes were logged, not that
  they are true, well-formed or authorised.
* **Local attackers** who can write to the log directory can rewrite it
  arbitrarily (including `HEAD`); this is detected only by clients that
  hold an older signed checkpoint and ask for a consistency proof.
* **Durability** relies on the OS and device honouring `fsync`/
  `F_FULLFSYNC`. Crash recovery is tested by constructing every torn-write
  state of an interrupted append by hand (`tests/recovery.rs`) and by
  SIGKILLing the CLI mid-append (`tests/cli.rs`); it has **not** been
  tested with real power loss or fault-injecting file systems.
* **Side channels.** Verification compares public data and is not
  constant-time; signing uses `ed25519-dalek`.

## Limitations

* Single writer, single node; the whole log is behind one lock and the
  `LOCK` file prevents a second process from opening it at all (even
  `tlog head` and `tlog export`, which only read it, fail while another
  process holds it).
* Open does not read `entries.dat` as a whole any more (see Storage),
  so damage to a committed entry other than the last is found when that
  entry is read or by `tlog check`, not on open.
* Rebuilding `index.dat` (first open of an older log, or after damage)
  still scans all of `entries.dat` and holds the new slots (16 bytes per
  entry) in memory while writing them.
* Entries are limited to 16 MiB, and to 65,535 bytes in logs that are to
  be exported as tiles.
* `tlog export` publishes a checkpoint with the log's own signature only.
  To publish one with cosignatures, use `tiles::export` from the library.
* Proof generation does `O(log² n)` 32-byte positional reads; there is no
  cache.
* Windows: the code builds against Windows APIs (`seek_read`/
  `seek_write`), but it is not tested in CI, and directory fsync is a
  no-op there.
* No HTTP server, no log pruning, no RFC 9162 wire formats, no SCTs.
* Witness cosignatures are Ed25519 only. C2SP recommends ML-DSA-44
  (type `0x06`) for new witnesses, and only ML-DSA-44 can make subtree
  cosignatures; neither is implemented. A policy file that lists an
  ML-DSA-44 witness is rejected rather than half understood.
* No fuzzing and no benchmarks yet (see issues), so there are no
  performance numbers in this README.

## Comparison

These are mature, production systems; tlog-rs is a learning-scale,
single-node implementation of the same core ideas.

| | tlog-rs | [Trillian](https://github.com/google/trillian) | [Tessera](https://github.com/transparency-dev/tessera) | [Sigsum](https://www.sigsum.org/) |
|---|---|---|---|---|
| What it is | library + CLI; exports static tiles; verifies witness cosignatures but runs no witness | general-purpose log server (gRPC); historically the backend of Google's CT logs | library for building tile-based ("static") logs | a minimal log design in which witness cosigning is central |
| Scale | one process, one machine, local files | distributed, database-backed | designed for large public logs on cloud or POSIX storage | public service |
| Production use | none | yes | yes | yes |

The rows about the other projects are a summary of their public
documentation, not something this repository tests. If you need a transparency log for real, use one of those.

## Testing

```sh
cargo test --all-features
```

| suite | what it checks |
|---|---|
| unit tests (`src/`) | hashing, tree arithmetic, text formats, Go `note` vectors, a real `sum.golang.org` checkpoint; cosignature known-answer vectors, real witness-cosigned checkpoints, `tlog-policy` parsing (the spec's example and a real policy); an export that stops before each of its steps, also with a simulated power failure |
| `tests/vectors.rs` | all 196 transparency-dev/merkle probes; RFC 6962 reference roots and node hashes; generated proofs byte-identical to reference proofs |
| `tests/properties.rs` | proptest: roots/proofs equal a naive transcription of RFC 6962; every proof verifies; bit flips, truncation, extension, wrong leaf/index/root and forked histories fail; batching does not change the tree; file and memory backends agree across reopen; any one-byte change to a cosigned checkpoint fails the policy |
| `tests/recovery.rs` | every torn prefix of an uncommitted append is discarded; zero-filled tails; stale `HEAD.tmp`; corruption of committed data is reported, not repaired; `index.dat` truncated at every byte, with a damaged header or slot, or missing (older logs) is rebuilt or reported, never trusted; locking |
| `tests/tiles.rs` | tiles equal their definition in the spec; a log written by Tessera verifies at every size and is reproduced byte for byte; damaged tiles, and files that would block or never end, are rejected; repeated exports write only what is new; every checkpoint seen while exports are running has all of its tiles |
| `tests/cli.rs` | end-to-end CLI workflow; SIGKILL during `tlog append` leaves whole batches only; SIGKILL during `tlog export` leaves a checkpoint with all of its tiles; `--witness-key`, `--witness-threshold` and `--policy` against real cosigned checkpoints and a cosigned local log |

At the time of writing `cargo test --all-features` runs 118 test
functions (including three doctests). CI runs fmt, clippy (`-D warnings`,
with and without default features), tests on Ubuntu and macOS, the MSRV
(1.89) tests, docs, `cargo-deny`, and the check of exported tiles with
Tessera. The latter needs Go:

```sh
cargo build --release
cd conformance && TLOG=../target/release/tlog go test -v
```

## Further reading

* [Verifying witness cosignatures in Rust: C2SP checkpoints, quorums and the traps in between](docs/blog/2026-12-21-verifying-witness-cosignatures-in-rust.md)

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Test vectors under
`tests/data/transparency-dev/` and the tile log under
`tests/data/tessera/` are Apache-2.0 (see the READMEs there);
the files under `tests/data/witness/` list their sources and licenses in
the README there.
