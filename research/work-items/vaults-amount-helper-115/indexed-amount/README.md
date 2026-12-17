# RE-010 #3925 vaults — probe both address maps before third settlement

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 29f451948efe466de072b967c37ce82cda39d7c6. MIT.

## Evidence

Change types: non-ui

Proof of change: before.log records the missing module. Previously the first
two address selections were input options. src/vaults/src/amount/index.rs
now accepts logical rows, control/index pairs and two seeds per map.
indexed_amount resolves cells, performs conversion, resolves balances and
uses the same key for third settlement via src/vaults/src/amount.rs.

Runtime logs: target.log includes the source and tool hashes, ELF VA
FDE records and caller, lookup, hash and probe bytes. See ../call-sites.tsv.
Calls 0x44a945f and 0x44a94ca use context offsets +0x60 and +0x370.
The lookups 0x4716be0 and 0x4716cc0 bypass hashing for counts 0 and 1.
They compare all 20 bytes at row +0x80 and +0x58 with strides 152 and 112.
Larger maps call 0x4717440 with seeds at +0x38/+0x40. RSI observed at
0x3ee6740 and 0x3ee69c0 agrees with SipHash-1-3 over the raw address.
Both probes shift by 57, mask the starting offset, inspect 16 controls,
and check candidate indices before comparing keys. The next group advances
by 16 then 32 then 48. Empty (255) terminates after candidates. Deleted
(128) does not. The index for bucket i is i+1 words behind control zero.
Bounds stops map the panic call to a Rust error carrying both arguments.

Test results: after.log records 1160/1160 per profile including 960 returns
and 100 bounds stops per map. The replay removes both raw probe hooks.
It covers all 20 single-byte decoy positions, empty and singleton maps,
320 normally populated cases with 7–10 rows, and stress tables with
synthetic fingerprints, deleted groups, wrap and deliberately bad indices.
Changing the shift from 57 to 56 at 0x3ee674a or 0x3ee69ca changes all
100 tested double hits per mutation. suite.log includes the prior replay.

## Reproduce

Root commands with packet present on base and change. On base only build
debug and compile probe to reproduce before.log. Default profiles and linker.

~~~bash
d=research/work-items/vaults-amount-helper-115/indexed-amount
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

Additional target.log ranges and regression command follow.

~~~bash
readelf -wf "$b" | grep -E 'pc=000000000(3ee6740|4717440|45927a0)'
for range in '4716be0 4716d8d' '3ee6740 3ee687c' '3ee69c0 3ee6aec' '4717440 47175ab'; do
  set -- $range
  objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$b"
done
PYTHONPATH=tools python3 -B "$d/../address-bonus/replay.py"
~~~

Static interpretation only. The prior address-bonus packet describes the
separate base evaluator and third once/memcmp hooks. First two defaults
are ready. Buckets omit mirrored controls. InvalidTable is a Rust guard
for unsupported malformed layouts. No panic runtime, ABI, byte identity,
mask, new registration or gate claim. Next trace the first lazy default
before conversion, including access on a hit.
