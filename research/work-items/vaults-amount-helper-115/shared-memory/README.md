# RE-010 #3925 vaults — diagnostics through failed conversion

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 33e0c563a22a32095fa6ead1737c30dee6dac5d1. MIT.

## Evidence

Change types: non-ui

Proof of change: before.log shows the missing caller. The vault API
previously lost overflow events and partial outputs on conversion stops.
src/vaults/src/amount.rs now joins BaseFallback::convert_rows from
fcb2b569f to both packed paths. packed_amount_reporting preserves
ordered diagnostic sites and bounds writes. The original API maps
errors back to the prior types and counts overflows on success.

Runtime logs: target.log gives ELF VA bytes. after.log records FDEs,
relative targets, raw output frequencies and full ordered stream hashes.
At 0x44a9484 the first context object plus 0x148 becomes R9. Unlike
../lazy-packed the evaluator follows 0x44a949d into 0x3beb980 in the
same memory. The selected cell holds start at +72. Values at +0x150
with count at +0x158 supply the 96-byte records read at 0x3bebb89.
0x3bebbaf reaches 0x448b800. The returning hook observes O at
0x648ba50 during conversion, S at 0x64765b8 and U at 0x64765d0.
After all three initializers the settlement overflow uses 0x648ba50
again (T). The four writes at 0x3bebd3c through 0x3bebd4c before
the bounds panic are compared via RAX. Digits give lazy readiness.

Test results: 384/384 per profile across wrapped rings and tree leaves.
96 normal, 96 bounds, 96 invalid products and 96 zero divisors. Shifting
the value pointer by eight changes 366 results. Discarding diagnostics
on stop loses 234 prefixes. tests.log records versions, digests, both
21-test runs and prior packet replays. make verify passed before sync,
catalogue-check reported stale shared README.md.

## Reproduce

Run at repo root with default linker, locked offline dependencies.
Compile probe.rs against the base debug rlib for before.log.

~~~bash
d=research/work-items/vaults-amount-helper-115/shared-memory
a=(--locked --offline --manifest-path src/vaults/Cargo.toml --target-dir work/vault)
for opt in '' --release; do cargo build "${a[@]}" $opt; cargo test "${a[@]}" $opt; done
rustc --edition=2021 $d/probe.rs --extern vaults=work/vault/debug/libvaults.rlib -L dependency=work/vault/debug/deps -o work/vault/p
for p in "$d" research/work-items/vaults-base-conversion-115/packed-store "$d/../lazy-packed"; do PYTHONPATH=tools python3 -B $p/replay.py; done
for r in '44a9480 44a94ac' '3beb980 3bebd62' '448b800 448b967'; do set -- $r; objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node; done
~~~

Synthetic singleton maps and absent third key. Once, memcmp, reporting
and panic services remain hooks. Static only, no unwind, concurrency,
ABI, compiled identity, masks, placement or gate claim. Next follow
owner and child keys from the positive weight prepass.
