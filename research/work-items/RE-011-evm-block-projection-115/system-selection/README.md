# RE-011 #3922 · System transaction block selection and absent results

Component evm-rpc, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `4d9b8924dbfe210eca1d7481e1fbba23c1b67fdb`. Independent Rust
in src/evm-rpc/src/handlers.rs and tests/handlers_and_routing.rs.

## Evidence

- Change types: non-ui
- Test results: 39 passed in each profile with the existing crate lock.
- Proof of change: system_archive_presence failed 5/10 HTTP comparisons
  on the base with only the new test. All ten now agree.
- Runtime logs: before.log, tests.log and target.log are offline only.

ELF VA registration calls 0x2a06463 (hash) and 0x2a06499 (number)
reach 0x2a28300 and 0x2a288e0 via six RELATIVE bindings in target.log.
The number route calls the same 0x2d10a60 visitor as number-read.
The hash handler checks 0x2698b20 and sets selector 5 on a hit.
On a miss 0x2a286fc supplies tag 3 and a high-bit-only word.
Both routes poll 0x2a0b970. Its archive call at 0x2a0ba32 reaches
0x2a0bf50. Reader tag 2 produces the same absent pair at 0x2a0bbe3
and 0x2a0bde7. A populated result instead uses 0x232dff0.

Both outer polls call 0x22d84e0. The tag 3 result branch in 0x260afa0
compares the word against 1 << 63 and writes the four bytes at 0x459f48
on equality. The other arm calls 0x255bc60, writing brackets even at
length zero. This supports null for pending and unknown hashes and []
for a present empty block. The fixture distinguishes genesis and head.
The in-memory backend models absent archive entries as None. Missing
numeric storage errors remain unresolved.

## Reproduce at repository root

```sh
p=research/work-items/RE-011-evm-block-projection-115/system-selection
python3 -B "$p/../number-read/replay.py" | diff -u "$p/../number-read/target.log" -
python3 -B "$p/replay.py" | diff -u "$p/target.log" -
cargo test --locked --offline --manifest-path src/evm-rpc/Cargo.toml
cargo test --locked --offline --manifest-path src/evm-rpc/Cargo.toml --release
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For before.log append `--test handlers_and_routing system_archive_presence`
to the debug invocation. Logs include versions and selected FDE-backed
instructions. Run with Python assertions enabled. Reader displacement,
absence marker and vector branch mutations all rejected. No normalization,
compiled match, runtime or gate claim. Next trace 0x22e0590 for populated
rows since Rust still emits hash strings.
