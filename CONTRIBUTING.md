# Contributing

Issues and pull requests are welcome. For anything larger than a small
fix, please open an issue first so we can agree on the approach.

## Before you open a pull request

```sh
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo test --no-default-features      # library only
```

If you changed the tile layout or the export, also run the
[conformance tests](README.md#testing), which need Go.

## Ground rules

- `#![forbid(unsafe_code)]` stays.
- Every behaviour change to hashing, proofs or the on-disk format needs a
  test, ideally against an external reference (RFC text, the
  transparency-dev vectors).
- Do not add benchmark numbers to the README that you did not measure;
  state the machine you measured on.

## License

By contributing you agree that your contributions are licensed under
both the MIT license and the Apache License 2.0, as described in the
README.
