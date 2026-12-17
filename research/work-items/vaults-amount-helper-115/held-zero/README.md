# RE-010 #3925 vaults — second store selection and held word

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Independent Rust in src/vaults/src/amount.rs. Set lo=0x44a94ad and hi=0x44a95bf.

## Evidence

Change types: non-ui
Test results: suite.log records 19 tests per profile and both dependent checks.
Proof of change: before.log retains missing API diagnostics. after.log checks 358 R13 observations at the third lookup and the corresponding final amounts through vault_amount_from_rows.
Runtime logs: target.log, after.log and suite.log are offline records.

0x44a94ca calls 0x4716cc0. A null return selects 0x64fd958.
Negation overflow on the selected header distinguishes the tree. Since
the search key is unsigned zero, only the first key or leftmost child
can win. The value at +0x60 is the first word of a 24-byte value.
Otherwise 0x45584b0 searches a ring, with the caller checking tag and
length before wrapping the index and loading at stride 32 plus 8.
A missing inner key keeps R13 zero even if the fallback contains zero.

The replay varies map presence, all heads and sizes at capacities 1,3,8,
null/empty and two-level trees, high keys and unsigned maximum values.
In-memory mutations move each load by eight bytes into a decoy word.
Held is an inferred name. Callers still supply resolved map values and
initialized defaults. Lazy initialization and third-store gating remain open.
A preliminary standalone rustc -O deque probe yielded lengths 291/286
against 289/284, outside the behavioral claim.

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
Baseline and change passed make verify. Both catalogue checks reported stale shared README.md.
