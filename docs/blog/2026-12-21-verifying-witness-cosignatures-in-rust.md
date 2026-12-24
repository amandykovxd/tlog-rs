# Verifying witness cosignatures in Rust: C2SP checkpoints, quorums and the traps in between

*2026-12-21, amandykovxd*

tlog-rs is a small transparency log I wrote to understand how the pieces
fit together: an append-only Merkle tree with RFC 6962 hashing, inclusion
and consistency proofs, signed checkpoints in the C2SP format that the Go
checksum database serves, and crash-safe file storage. The latest piece
is verification of witness cosignatures and C2SP `tlog-policy` files.
This post walks through that part: what gets signed, which details
were easy to get wrong, and how I tested it without official test vectors.

## Checkpoints, and why one signature is not enough

A checkpoint is a short signed note that commits the log to a tree size
and a root hash:

```text
keyserver.geomys.org
87
PJRZgsszG57OUlQNR9MbZwOTAHJiDSuXeGfMp6F5O2Y=

— keyserver.geomys.org FrMVCTUo0AnDlXqWHD268+ef+C9FhgL6Gz9vMryHT661N6TlSEtuDSygISdj3kLMTjb1UjFGIif4n7ZdsASMfXwkXAU=
```

The body is the origin, the size and the base64 root. After a blank
line come signature lines: an em dash, the key name, and base64 of a
4-byte key hash followed by the signature. With a checkpoint in hand, a
client can check inclusion and consistency proofs in `O(log n)` hashes.

The log's own signature does not stop a split view. A malicious operator
can sign two internally consistent trees and show each one to a
different set of clients. Every proof checks out for everyone, because
each client only ever sees its own branch.

Witnesses close that gap. A witness keeps the last checkpoint it
cosigned for each log and only cosigns a new one if the log proves it is
consistent with that one. If clients require cosignatures from a quorum
of independent witnesses, a split view needs enough witnesses to
misbehave as well.

## What a cosignature signs

C2SP `tlog-cosignature` defines signature type `0x04`. The signature
blob is the usual 4-byte key hash, then an 8-byte big-endian timestamp,
then a 64-byte Ed25519 signature. The signed message is not the note
text itself but a prefixed version of it. In `src/note.rs`:

```rust
/// The message an Ed25519 cosignature signs (`cosignature/v1`).
fn cosigned_message(timestamp: u64, text: &str) -> Vec<u8> {
    format!("cosignature/v1\ntime {timestamp}\n{text}").into_bytes()
}
```

So for the checkpoint above the witness signs:

```text
cosignature/v1
time 1797855460
keyserver.geomys.org
87
PJRZgsszG57OUlQNR9MbZwOTAHJiDSuXeGfMp6F5O2Y=
```

The timestamp sits in two places: in binary inside the blob, and in
decimal inside the signed message. The verifier reads it from the blob
and rebuilds the message from that, so a changed timestamp breaks the
signature. Decoding the start of the Geomys witness's blob gives
`a3e0 0fe2` (the key hash) and `0000 0000 6b29 18e4`, which is
1797855460, or 2026-12-21T12:17:40Z.

Parsing the blob is strict about length and range:

```rust
fn split_cosignature(sig: &[u8]) -> Option<(u64, &[u8])> {
    if sig.len() != 8 + 64 {
        return None;
    }
    let (ts, sig) = sig.split_first_chunk::<8>()?;
    let ts = u64::from_be_bytes(*ts);
    (ts <= MAX_TIMESTAMP).then_some((ts, sig))
}
```

`MAX_TIMESTAMP` is `i64::MAX as u64`. The spec caps timestamps at
2^63 - 1, and a perfectly valid Ed25519 signature over a timestamp of
2^63 is still rejected. Ed25519 verification goes through
`verify_strict`.

## Trap 1: the type byte is part of the key hash

The key hash is the first four bytes of
`SHA-256(name || "\n" || type || public key)`. The same Ed25519 key under
the same name therefore has two key hashes, one per signature type. The
test key `witness.example/w1` hashes to `141f260a` as a cosignature key
(`0x04`) and to `34c406a6` as a plain Ed25519 key (`0x01`).

This keeps the two signature types apart, which is what you want. A
test in `note.rs` takes a cosignature, relabels its key hash as the
Ed25519 key's, and checks that it fails to verify, and the same the
other way around. It also means a verifier that has the right public
key with the wrong type byte will not find the signature line at all.

That is the case with the Armored Witness. Those devices publish `0x01`
vkeys but sign `0x04` cosignatures. Passed as they are, the keys match no
signature line in a real checkpoint they cosigned; the test
`interop_armored_witness` asserts exactly that. The CLI converts them,
as Go's `transparency-dev/formats` does:

```rust
fn witness_key(vkey: &str) -> CliResult<Verifier> {
    let v = Verifier::from_vkey(vkey).map_err(|e| format!("--witness-key {vkey}: {e}"))?;
    Ok(match v.signature_type() {
        SignatureType::Ed25519 => Verifier::new_cosignature(v.name(), *v.public_key())?,
        _ => v,
    })
}
```

## Trap 2: the origin is not always the key name

`tlog-policy` says that without an explicit origin, the checkpoint's
origin must be the key name of the log that signed it. That holds for
the age keyserver, but not for the Armored Witness firmware log, whose
key is named `transparency.dev-aw-ftlog-ci-3` while the origin is
`transparency.dev/armored-witness/firmware_transparency/ci/3`. The Go
checksum database is another example. `Policy::open_checkpoint` takes an
optional expected origin for those logs, and the CLI has `--origin`.
Leave it out and you get:

```console
tlog: armored-witness-ci-3-checkpoint.txt: verification failed: checkpoint origin "transparency.dev/armored-witness/firmware_transparency/ci/3" does not match expected "transparency.dev-aw-ftlog-ci-3"
```

With `--origin`, both cosignatures verify and the CLI prints their
timestamps, 2024-10-23T15:48:23Z and 2024-10-23T15:48:19Z.

## Policies, and why the parser is strict

A policy file lists trusted logs, named witnesses, groups with a
threshold, and one quorum. This is the real policy that the
`age-keylookup` client uses for the keyserver log, unchanged:

```text
log keyserver.geomys.org+16b31509+ARLJ+pmTj78HzTeBj04V+LVfB+GFAQyrg54CRIju7Nn8
witness TrustFabric transparency.dev/DEV:witness-little-garden+d8042a87+BCtusOxINQNUTN5Oj8HObRkh2yHf/MwYaGX4CPdiVEPM https://api.transparency.dev/dev/witness/little-garden/
witness Mullvad witness.stagemole.eu+67f7aea0+BEqSG3yu9YrmcM3BHvQYTxwFj3uSWakQepafafpUqklv https://witness.stagemole.eu/
witness Geomys witness.navigli.sunlight.geomys.org+a3e00fe2+BNy/co4C1Hn1p+INwJrfUlgz7W55dSZReusH/GhUhJ/G https://witness.navigli.sunlight.geomys.org/
group public 2 TrustFabric Mullvad Geomys
quorum public
```

In memory a quorum is a small tree, and checking it is a short
recursive function:

```rust
fn satisfied_by(&self, sigs: &[NoteSignature]) -> bool {
    match self {
        Quorum::None => true,
        Quorum::Witness(v) => sigs
            .iter()
            .any(|s| s.name == v.name() && s.hash == v.key_hash()),
        Quorum::Group { threshold, members } => {
            members.iter().filter(|m| m.satisfied_by(sigs)).count() >= *threshold
        }
    }
}
```

`sigs` holds only signatures that already verified. A line that claims
to come from a policy key but does not verify is an error, not something
to skip.

The parser follows the spec and sigsum-go's parser closely. Groups and
the quorum can only refer to names defined above them. A name can be a
group member at most once. The threshold must be between 1 and the
number of members, or `all` or `any`. There must be exactly one quorum
line. The same public key cannot be listed twice, even under different
names. Only tab and newline are allowed as control characters, so a file
with `\r\n` line endings is rejected. Logs, witnesses and groups are
each capped at 256.

The reason is that a policy decides what a client trusts. If one parser
reads `group public 2 Geomys Geomys` as a 2-of-2 that a single
cosignature satisfies, and another rejects it, the same file means two
different things. I would rather fail loudly:

```console
$ tlog verify checkpoint --policy <(sed 's/Geomys$/Geomys Geomys/' keyserver.geomys.org-policy.txt) keyserver.geomys.org-checkpoint.txt
tlog: /dev/fd/12: malformed input: policy: line 5: "Geomys" is already a group member
$ tlog verify checkpoint --policy <(sed 's/$/\r/' keyserver.geomys.org-policy.txt) keyserver.geomys.org-checkpoint.txt
tlog: /dev/fd/12: malformed input: policy: line 1: carriage return (lines must end in \n only)
```

## A real checkpoint against a 2-of-3 policy

The checkpoint in `tests/data/witness/` was fetched from
`https://keyserver.geomys.org/tlog/checkpoint` on 2026-12-21. It carries
the log signature and cosignatures from two of the three witnesses in
the policy. I ran these from a fresh clone today (`tlog` is
`target/release/tlog`):

```console
$ cd tests/data/witness
$ tlog verify checkpoint --policy keyserver.geomys.org-policy.txt keyserver.geomys.org-checkpoint.txt
ok: checkpoint for keyserver.geomys.org at size 87, root PJRZgsszG57OUlQNR9MbZwOTAHJiDSuXeGfMp6F5O2Y=
cosigned by witness.navigli.sunlight.geomys.org at 2026-12-21T12:17:40Z
cosigned by transparency.dev/DEV:witness-little-garden at 2026-12-21T12:17:40Z
$ tlog verify checkpoint --policy <(sed 's/public 2/public all/' keyserver.geomys.org-policy.txt) keyserver.geomys.org-checkpoint.txt
tlog: keyserver.geomys.org-checkpoint.txt: verification failed: witness cosignatures do not satisfy the policy (verified: witness.navigli.sunlight.geomys.org, transparency.dev/DEV:witness-little-garden)
$ tlog verify checkpoint --policy keyserver.geomys.org-policy.txt <(sed 's/^87$/88/' keyserver.geomys.org-checkpoint.txt)
tlog: /dev/fd/12: verification failed: invalid signature for key keyserver.geomys.org+16b31509
```

Two of three passes. Asking for all three fails and names the two that
did verify. Changing the size to 88 fails at the log signature, before
the quorum is even looked at. Each failure exits with status 1.

## Testing without official vectors

I could not find a published cosignature together with the public key
that made it, in C2SP or in the Go implementations. So the cosignature
tests come from three sources, and none of them is an official
known-answer test.

First, the message layout is checked against the example signed message
in the C2SP spec and against sigsum-go's `TestToCosignedData`.

Second, I computed vectors outside the crate with Python's
`cryptography` package. Ed25519 is deterministic, so a fixed seed gives
fixed signatures. The witness is `witness.example/w1` with seed
`[4; 32]`, over the spec's example checkpoint at the spec's timestamp
1679315147, plus timestamps 0, 2^63 - 1 and 2^63 (the last one must be
rejected) and a variant with an extension line. The Rust `Cosigner`
reproduces these byte for byte, and the verifier accepts them.

Third, real checkpoints that real witnesses cosigned: the keyserver one
above, and an Armored Witness checkpoint from the
`transparency-dev/distributor` README. Both also verified with an
independent Python script, which I did not commit.

On top of that there is a proptest. For a random size, root, extension
lines and timestamp, it signs and cosigns a checkpoint, checks that the
policy accepts it, then XORs one random byte with a nonzero value and
checks that the policy rejects it:

```rust
let note = cp.sign(&[&log]).unwrap() + &cp.cosign(&witness, timestamp).unwrap();
let sc = policy.open_checkpoint(note.as_bytes(), None).unwrap();
prop_assert_eq!(&sc.checkpoint, &cp);
prop_assert_eq!(sc.note.verified[1].timestamp, Some(timestamp));

let mut bad = note.into_bytes();
let i = pos.index(bad.len());
bad[i] ^= delta;
prop_assert!(policy.open_checkpoint(&bad, None).is_err());
```

It runs 256 cases. Every byte matters here: the body is signed, the
signature lines carry the key hash, timestamp and signature, and even
the em dash and the blank line are structure that the parser checks.

## The tree underneath

The proofs are checked against the transparency-dev/merkle test data,
copied unmodified at a pinned commit: 196 JSON probes, 98 for inclusion
and 98 for consistency. Every probe must verify or fail as the reference
says. For the happy-path probes built from the RFC 6962 reference
leaves, the proofs that tlog-rs generates must be byte-identical to the
reference; that covers 10 proofs. One consistency probe cannot be
expressed, because Go accepts non-32-byte roots when the sizes are
equal and my API takes a 32-byte `Hash`. The test lists it by name
instead of skipping it quietly.

## Opening a log without reading all of it

Storage is four files plus a lock. An append writes entries, index
slots and hashes, flushing after each step, and then atomically replaces
`HEAD`, which is the only record of the committed size. `index.dat`
stores a 16-byte slot per entry (offset, length, CRC), so opening a log
checks only the last committed slot against its record instead of
reading and checksumming all of `entries.dat`. A missing or damaged
index is rebuilt by scanning.

The repo did not record numbers for this, so I measured it today. A
small example program created a log of 1,000,000 entries of 38 bytes
with the last version before the index (commit `f13f234`), then timed
`FileStorage::open` 21 times on that version and on the current one.
This was on an Apple M4 with macOS 27.3 and a warm page cache, so it
measures CPU and syscalls, not the disk:

| version | median `FileStorage::open` |
|---|---|
| `f13f234`, no index | 12.971 ms |
| current, first open (builds `index.dat`) | 43.762 ms (one run) |
| current, with `index.dat` | 0.068 ms |

A second run of 21 gave 13.966 ms and 0.066 ms. The program is not in
the repo; it only calls `Log::append_batch` and `FileStorage::open`.

## Try it

```console
$ git clone https://github.com/qoima-wallet/tlog-rs
$ cd tlog-rs
$ cargo build --release
$ cd tests/data/witness
$ ../../../target/release/tlog verify checkpoint --policy keyserver.geomys.org-policy.txt keyserver.geomys.org-checkpoint.txt
```

`cargo test` runs 84 tests: 40 unit tests, 1 in the CLI binary, 6 CLI,
7 property, 23 recovery, 5 vector and 2 doc tests.

## Limitations

- Only Ed25519. ML-DSA-44 cosignatures and subtree cosignatures are not
  implemented.
- No witness server. The crate can verify and make cosignatures, but it
  does not run a witness or submit checkpoints to one (C2SP
  `tlog-witness`). A log built with it needs external witnesses and
  something that collects their cosignatures.
- No freshness check. Cosignature timestamps are reported and printed,
  but an old cosigned checkpoint still verifies. A client that wants
  fresh checkpoints has to compare the timestamps with its own clock.
- It is a learning-scale, single-node log, not a replacement for
  Trillian, Tessera or Sigsum.

The code is at <https://github.com/qoima-wallet/tlog-rs>. The cosignature
code is in `src/note.rs`, policies are in `src/policy.rs`, and the real
checkpoints are in `tests/data/witness/`.
