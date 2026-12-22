# A tile log written by Tessera

`log/` is copied unmodified from `testdata/log` in
<https://github.com/transparency-dev/tessera> at tag `v1.0.4` (commit
`6bca8e8d5e23c9941f2b8a08f512b373f7131730`), without its `.state`
directory. Tessera's POSIX storage driver wrote it (`testdata/build_log.sh`
in the same repository): 15 entries appended one at a time, with the
checkpoint of every tree size kept as `checkpoint.<size>`.

The files are licensed under the Apache License, Version 2.0, by their
authors (Copyright Google LLC and the Tessera authors). See
<https://github.com/transparency-dev/tessera/blob/v1.0.4/LICENSE>.

They are consumed by `tests/tiles.rs`. The log's key pair is a published
test key from `build_log.sh`.
