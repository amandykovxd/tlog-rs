# Witness-cosigned checkpoints

Real checkpoints cosigned by real witnesses (C2SP `tlog-cosignature`,
signature type `0x04`), used by the interoperability tests. None of
these keys or signatures was produced by this project.

| file | source |
|---|---|
| `keyserver.geomys.org-checkpoint.txt` | `https://keyserver.geomys.org/tlog/checkpoint`, fetched 2026-12-21. Signed by the log and cosigned by two of the three witnesses in the policy below. |
| `keyserver.geomys.org-policy.txt` | The C2SP `tlog-policy` file that the `age-keylookup` client uses for that log: [`cmd/age-keylookup/default_policy.txt`](https://github.com/FiloSottile/torchwood/blob/e5b50faaad78fe2742e16a770be08746fc1f604e/cmd/age-keylookup/default_policy.txt) in `filippo.io/torchwood` (BSD-3-Clause), unchanged. |
| `armored-witness-ci-3-checkpoint.txt` | A checkpoint of the Armored Witness CI firmware log cosigned by two Armored Witness devices on 2024-10-23, copied from the README of [`transparency-dev/distributor`](https://github.com/transparency-dev/distributor/blob/e05cfaff3ebfbe46ce7ff246d01d4b8790327b45/README.md) (Apache-2.0). The log and witness keys are in that repository's `config/logs.yaml` and `config/witnesses-prod.yaml`; the witnesses publish type `0x01` vkeys but sign type `0x04` cosignatures. |
