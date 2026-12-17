# RE-005 · Restore three standalone adapter replays after package renames

Issue #3929, serialization. Base `1dec37ecdc79e74e39a9613247bb98ca20596752`.
Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Commit `e3b40e914` renamed the three packages below. Their individual
locks still named the old packages, blocking the locked tests recorded in
[the original replay](../replay.tsv). The [offline log](offline.log)
retains the first error per failed build and the subsequent test results
with local paths, build chatter and empty suites omitted.

| Odd index | ELF VA | Restored assertion |
| --- | --- | --- |
| 119 | 0x5822910 | Fixed20 scalar append preserves a prefix across the 1/3/5/9 byte transitions |
| 131 | 0x5821250 | Marker 254 at lengths 8 and 9 distinguishes expected fields 3 and 2, cursor movement and the later failed charge |
| 189 | 0x29360e0 | Octet counter replays the frozen marker and payload overflow states |

The three negative controls on the base were Cargo lock refusals. After
offline lock regeneration, indices 119 and 131 failed with E0432 on the old
test imports. Each lock now changes only the local package name. Both tests
use the corresponding manifest name. No production source, imported code,
dependency or fixture changed. All three pass in both profiles. The Python
test checks each unmasked FDE against the original SHA-256 in the linked
table. These checks restore bounded coverage without changing any gate.

## Offline replay

Use Linux x86-64, Python 3.12.3 and Rust 1.95.0. On the base, reproduce
the lock errors with the debug command below, then run
`cargo +1.95.0 generate-lockfile --offline --manifest-path "$p/Cargo.toml"`
for each package to isolate the import errors. On the fixed tree run

```bash
export CARGO_TARGET_DIR="$PWD/work/target-pr-triage-a" PYTHONDONTWRITEBYTECODE=1
export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OPT_LEVEL=3
python3 -m unittest discover -s tests -p test_node115_odd_module_replay.py -v
for p in src/node115-fixed20-record-encoder/scalar src/node115-gossip-response-record/reader src/node115-octet-record-encoder/counter; do
    cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
    cargo +1.95.0 test --offline --locked --release --manifest-path "$p/Cargo.toml"
done
```

The previous 39-package script is historical. The runtime now depends
directly on `src/node115-replay-wire-encoder` in place of adapter 17.
No adapter is recreated. A remaining question is whether the sender retains
the same partial-write state when resuming the selected frame.
