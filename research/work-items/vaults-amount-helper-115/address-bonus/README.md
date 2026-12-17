# RE-010 #3925 vaults — convert rows through third-address settlement

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a23f92ba2bfefc8a20cf99d80eb5cc02cb7cb0c5. MIT.

## Evidence

Change types: non-ui

Proof of change: before.log shows the missing API. Previously vaults required
a bonus callback and weight_update required supplied base and held amounts.
src/vaults/src/amount.rs now connects the selected row conversion and held
store to ThirdAmounts::finish via vault_amount_with_third.

Runtime logs: target.log records ELF VAs, hashes, FDEs, relocations and
caller bytes. See ../../RE-001-node115-vault-weight-update/extra-total/offline.log
for third-index and conversion bodies, and ../call-sites.tsv for caller
edges. At 0x44a949d both selectors are one. The first returned word survives
the balance lookup. At 0x44a95da the same address selects the third value.
A zero-key hit reaches 0x44a9687 with both selectors zero and factor store
at context +0x58. Only a clear tag admits the unsigned result before
saturation and /100. Field names are inferred.

Test results: after.log records 1536/1536 comparisons per profile of signed
result, ordered sum events, four accumulator words and two overflow counts.
The first two examples differ by one factor unit and yield 8 versus 7.
Changing the factor displacement at 0x3694a3f changes 160 outputs. Inverting
the tag branch at 0x44a9691 changes 344 (inactive payload synthetic).
suite.log covers focused tests and checks.

## Reproduce

Root commands with packet present on base and change. On base only build
debug and compile probe to reproduce before.log. Default profiles and linker.

~~~bash
d=research/work-items/vaults-amount-helper-115/address-bonus
args=(--locked --offline --manifest-path src/vaults/Cargo.toml --target-dir work/vault)
cargo build "${args[@]}"
rustc --edition=2021 "$d/probe.rs" --extern vaults=work/vault/debug/libvaults.rlib -L dependency=work/vault/debug/deps -o work/vault/bonus
cargo build --release "${args[@]}"
PYTHONPATH=tools python3 -B "$d/replay.py"
cargo test "${args[@]}"
cargo test --release "${args[@]}"
for m in exchange action-dispatch; do
  cargo check --offline --locked --manifest-path src/$m/Cargo.toml --target-dir work/vdeps
done
make verify catalogue-check
b=artifacts/node/115/hl-node
readelf -wf "$b" | grep -E 'pc=000000000(44a9430|3694920|3beb980|369a210|4716be0|4716cc0|3ee69c0)'
readelf -rW "$b" | grep -E '^000000000(64dfaf8|64e6498|64e6d20)'
objdump -d -Mintel --start-address=0x44a9430 --stop-address=0x44a96d9 "$b"
~~~

Static interpretation only. Replay runs the prior 1024-case extra-total
probe first and reuses its evaluator. Base rows live in a separate evaluator
selected by the observed cell pointer. Synthetic singleton address maps,
defaults, returning reports, memcmp and once hooks limit scope. Rust receives
the first two address selections. No layout, byte identity, mask, registration
or gate claim. Next resolve the address selections from a shared key.
