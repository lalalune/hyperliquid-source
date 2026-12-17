# RE-010 #3925 vaults — parameter rows through the indexed weight amount

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at defdf513f044252f21c3b14431fe41567f350bb8. Partial semantics only.

## Evidence

Change types: non-ui

Proof of change: Previously a nonempty indexed cell required an external
conversion callback. IndexedAmounts::amount_with_parameters now projects
the four-word conversion to word zero at 0x44a94a3, before the lookup at
0x44a94ca. This joins the actual parameter rows, held amount and third
conversion in src/node115-vault-weight-update/amount.rs. On a base stop
only the first shared fallback is forced. The later stores are untouched.

Runtime logs: offline.log records complete FDE bytes and VA disassembly
for 0x44a9430, 0x3beb980 and 0x448b800 plus both linking relocations.
The indexed-amount replay supplies the connected context and also reruns
its earlier controls. Each new fixture uses one matching address per
index, a two-row wrapped base ring, three 96-byte parameters and a third
store with key zero. The evaluator follows the instruction stream with
synthetic memory. The Rust probe compares signed result or stop, ordered
diagnostics and three initialization bits. S/U are signed/unsigned loop
events, H is held plus extra, R and T distinguish the row and final adds.

The first two comparisons in tests.log after Cargo results retain failed
harness trials. Grouping by location alone gave 97 differences. The calls
at 0x448b959 and 0x44a9771 both pass 0x648ba50. Distinguishing them by
reachability before/after the held lookup left 88. Case 492 multiplied
123 by -9223372036854775807 and incorrectly continued to 92233720368547923
in the outer evaluator. Its imul2 handler omits OF. For 0x448b81c only,
replay now uses the existing base conversion evaluator step that sets OF
for JO at 0x448b821. No source behavior or shared tooling changed in
response. The separate base-rows comparison also replayed unchanged.

Test results: 512/512 identical in each build, comprising 272 returns,
47 bounds stops, 46 zero divisions and 147 invalid products. Substituting
word three, bypassing conversion and omitting held changed respectively
154, 133 and 217 outputs. tests.log pins Rust inputs and tool versions.

## Reproduce

Run from root with Python capstone, rustc edition 2021 opt-level 0 and 3
and the existing lockfile.

```sh
export PYTHONPATH=tools
p=research/work-items/RE-001-node115-vault-weight-update
s=src/node115-vault-weight-update
for r in base-rows parameter-amount; do
  python3 -B $p/$r/replay.py | sed 's/ *$//' | diff - $p/$r/offline.log
  sha256sum -c $p/$r/MANIFEST.sha256
done
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo test --offline --locked --release --manifest-path $s/Cargo.toml
```

No captured execution, new dependencies, compiled placement, masks or
gate requested. Assumes valid maps. Initialization, comparison of address
bytes, returning diagnostics and terminal panic edges remain modeled.
The comparison ends at the amount return. Next trace the child prepass
with parameter-backed amounts and verify the order of child overflow
events relative to conversion stops.
