# RE-011 #3922 — Buffered map key dispatch

Linux x86-64 evm-rpc, node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base 601ba7366f6849dd7d4e3bdb7ae7bdd794da6434, replayed after sync to
3b2ea9842ac622b988d70396a5f1e38e5c8d1111. MIT Rust, no new dependencies.

## Reproduce

From root, Python 3.12, Capstone 5, GNU readelf and rustc versions in log.

```sh
s=src/node115-evm-rpc-field-identifier-expecting
p=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/map-keys
python3 "$p/replay.py" >work/keylog
cmp work/keylog "$p/offline.log"
cargo test --locked --offline --manifest-path "$s/Cargo.toml"
python3 -m unittest discover -s tests -p test_evm_rpc_field_identifier_expecting_identity_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: The sibling decoder-owners packet established writer uses. New keys.rs implements the previously open key selection in all three buffered map loops. ELF VA ranges below are half-open FDEs. The analysis starts at the tag load and ends before field state checks, next pair or invalid-type construction.

| FDE | Tag load | Relative table | Selected guards |
|---|---|---|---|
| 16fdba0..16fdf82 | 16fdc0e | 47ddf4 | 16fdca9 result |
| 16fdf90..16fe4d2 | 16fe01e | 47de88 | 16fe0b9 error |
| 16fe920..16ff3b2 | 16feabe | 47def4 | 16febfc code, 16fec63 message, 16fecc7 data |

Tags 1 and 4 use +1 byte and +8 qword respectively. The nested decoder clamps at 3 before using 47df30. Single-field schemas accept zero only. Tags 12/14 use +16 pointer and +24 length, 13/15 use +8 and +16. The last pair of tags uses bytewise comparisons. Every other tag leads to the field diagnostic call. Unknown names and excess indices advance without a value read. Names inferred from comparison bytes and paired writers. These are buffered tags, with no claim that arbitrary tags are reachable on the wire.

Runtime logs: [offline.log](offline.log) records FDE hashes, branch bytes, actual table entries, sample decisions and stream digests. Only independently compiled probes ran.

Test results: Seven Cargo and three Python tests passed. make doctor and make verify passed at 601ba7366. make catalogue-check reported stale README.md there. At 3b2ea9842 make verify stopped at a packet digest mismatch for src/node115-risk-candidate-scan/lib.rs outside this change.

## Implementation and comparison

Independent module consumed by tests/map_keys.rs and probe.rs, preserving the registered lib.rs. Static operand analysis evaluates the reached comparisons and branches on synthetic slots. Both Rust opt levels 0 and 3 match 2688/2688 decisions each over 896 fixtures including all tag bytes, all byte indices, wide indices, length changes and per-position mutations. Inverting each packed equality separately causes 42, 38 and 46 disagreements.

## Results and limitations

No machine byte comparison, normalization, new registration or gate. Payload projection is supplied. Allocation, duplicate handling, helper effects and complete map parsing remain open. Next resolve value conversion at 0x1705900 for code.
