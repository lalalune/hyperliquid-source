# RE-010 #3925 vaults — third store membership and extra call

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Independent Rust in src/vaults/src/amount.rs. Set lo=0x44a95bf and hi=0x44a96a9.

## Evidence

Change types: non-ui
Test results: 19 tests per profile, both dependent checks and previous 358 held and 324 conversion comparisons passed. Rerun python3 -u on ../held-zero/replay.py and ../converted-cell/replay.py from root using their repo-relative paths.
Proof of change: before.log records missing Rust API errors. after.log compares 696 amounts, ordered overflow events and extra call counts, including 432 skips and 264 calls.
Runtime logs: target.log, suite.log and after.log.

The third returned store uses the same high-bit-only niche. At 0x44a95f7
the tree reads count +0x1c2, keys +0x168 and child pointers +0x1c8.
The deque calls 0x455b7b0 and tests the full result tag at 0x44a9662.
Either zero-key hit reaches 0x44a9671. The call at 0x44a9687 receives
the store, two zero arguments and context +0x58. Only a clear low bit
in the returned flag admits the second word. The callback models this
boundary. Payload types and bonus terminology are inferred.

Cases cross 29 store layouts with two signed starts, three held selections
and flags 0,1,2,255. Rust also tests a tagged nonempty conversion and an
early division stop with a panic-on-call callback. Independent mutations
invert the deque and tree branches or test bit one. Each changes 1 to 0.
The callback internals at 0x3694920..0x3694ba9, map probes, lazy defaults
and action integration remain open.

## Reproduce

From repo root, set d to this packet's directory. Run the build and replay
on the recorded base with the packet available and then on the change.

```bash
args=(--offline --locked --manifest-path src/vaults/Cargo.toml --target-dir work/vault)
cargo build "${args[@]}"
python3 -u "$d/replay.py"
cargo test "${args[@]}"
cargo test --release "${args[@]}"
for m in exchange action-dispatch; do
  cargo check --offline --locked --manifest-path src/$m/Cargo.toml --target-dir work/vdeps
done
make verify catalogue-check
b=artifacts/node/115/hl-node
readelf -wf "$b" | grep -E 'pc=000000000(44a9430|45584b0|455b7b0)'
objdump -Mintel -d --start-address=$lo --stop-address=$hi "$b"
```

target.log includes the base revision, changed source digest, tooling,
ELF VAs and raw call-site bytes. See ../call-sites.tsv for xrefs.
Only the independently built Rust ran natively. The Python evaluator
interprets static instructions with synthetic memory, recording hooks for
base conversion, third map resolution and extra calculation. The earlier
converted-cell packet separately exercises the conversion. The tree inputs
are logical maps, without a native layout guarantee. No masks or new window
registration. The two deque searches already have rust-alloc registrations
under foundation. No full identity or gate claim.
On base 3b08f94ed with this change, make verify reported a digest mismatch in unchanged src/node115-risk-candidate-scan/lib.rs. The separate catalogue result is recorded in suite.log.
