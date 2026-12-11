# transparency-dev/merkle test vectors

The `inclusion/` and `consistency/` directories are copied unmodified from
<https://github.com/transparency-dev/merkle/tree/main/testdata> at commit
`29b90f24a06d3f3fc564771b568414cb76227931`.

They are licensed under the Apache License, Version 2.0, by their authors
(Copyright Google LLC and the transparency-dev contributors). See
<https://github.com/transparency-dev/merkle/blob/main/LICENSE>.

Each JSON file describes one verification probe (`wantErr` says whether
verification must fail). They are consumed by `tests/vectors.rs`.
