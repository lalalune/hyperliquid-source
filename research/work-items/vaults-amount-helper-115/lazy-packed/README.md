# RE-010 #3925 vaults lazy lookups through packed conversion

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base a960241add0576f72bef83d7a79f49963ae306b2. MIT.

## Evidence

Change types: non-ui

Proof of change: before.log records the missing entry point. The separate
indexed-amount paths previously took either ready defaults with decoded
cells or an infallible callback for nonempty cells. In src/vaults/src/amount.rs
packed_amount now takes weight-update IndexedAmounts and the 96-byte
records. It resolves both seeded tables, evaluates nonempty cells and
propagates stops before the held and third lookups.

Runtime logs: target.log records toolchain, input hashes, ELF VA FDEs,
relocations and bytes. See ../call-sites.tsv. The first lookup returns
at 0x44a9464. The state test branches to 0x44a96d9 before conditional
selection at 0x44a947c. The call at 0x44a949d via 0x64e6d20 reaches
0x3beb980. Only after return does 0x44a94ca probe the held table.
0x44a94cf tests the second state before selection at 0x44a94e7.
Both cold calls resolve to 0x5c87d50. Initial pointers at 0x64fda80
and 0x64fd958 resolve to the two empty constructors. See sibling family
RE-001-node115-vault-weight-update/{base-default,held-default,third-default}
for callback traces. 0x44a95da reaches 0x369a210 before optional 0x3694920.

Test results: after.log first replays ../indexed-amount and its dependencies.
New comparisons are 512/512 per profile including 368 returns with four
accumulators, event counts, final value and ordered settlement diagnostics.
The 48 bounds, 48 unwrap and 48 divide stops leave only the first default
ready. Three digits record base, held and third readiness. The early held
lookup mutant preserves error classes while changing 144/144 stop states.
The grid covers empty, singleton, four and eight rows, hit and miss, both
base representations, wrapped target rings and cold defaults even on hits.
suite.log records 21 passing vault tests per profile and action-dispatch
success. Exchange --locked rejected its unchanged lockfile. make verify
passed on base. catalogue-check found stale shared README.md.

## Reproduce

From root with packet present. Compile the standalone caller on base
for before.log. Default linker and Cargo profiles.

~~~bash
d=research/work-items/vaults-amount-helper-115/lazy-packed
args=(--locked --offline --manifest-path src/vaults/Cargo.toml --target-dir work/vault)
cargo build "${args[@]}"
rustc --edition=2021 "$d/probe.rs" --extern vaults=work/vault/debug/libvaults.rlib -L dependency=work/vault/debug/deps -o work/vault/packed
cargo build --release "${args[@]}"
PYTHONPATH=tools python3 -B "$d/replay.py"
cargo test "${args[@]}"
cargo test --release "${args[@]}"
for m in exchange action-dispatch; do cargo check --offline --locked --manifest-path src/$m/Cargo.toml --target-dir work/vdeps; done
make verify catalogue-check
b=artifacts/node/115/hl-node
readelf -wf "$b" | grep -E 'pc=000000000(44a9430|3beb980|4716be0|4716cc0|3694920|44e9f40|3d25c00)'
readelf -rW "$b" | grep -E '^000000000(64df9f0|64e6d20|64fda80|64fd958|64e6498)'
for range in '44a9430 44a97af' '44e9f40 44e9f8d' '3d25c00 3d25c32'; do set -- $range; objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$b"; done
~~~

Static only. The caller evaluator uses a synthetic cell token for the
signed start and bridges the selected pointer to a separate evaluator
with start at +72. See vaults-base-conversion-115/packed-store for
payload and value layout controls. Once, memcmp, panic and diagnostic
services remain hooks. Rust checks final readiness, the target evaluator
also checks initializer order. No concurrent initialization, malformed
address tables, panic unwinding, ABI or compiled identity claim. No masks,
registrations or gate changes. Next trace nonempty conversion in one
shared evaluator memory from the weight prepass value-array pointer.
