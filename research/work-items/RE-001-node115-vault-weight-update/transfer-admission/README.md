# RE-010 #3925 vaults — admission through the saved transfer aggregate

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base bfc7ffdc002fb457317b8d2f1e527c62c77ada43. MIT.

## Evidence

Change types: non-ui

Proof of change: src/node115-vault-weight-update/lib.rs previously required
the caller to supply initial and assume admission. Transfer::admit now
computes the saved argument, rejection code or panic boundary. In the
complete ELF VA FDE 0x44ae810..0x44af2e1, 0x44ae82d compares all 64 bits
before the policy byte at +0xb5. The owner call at 0x44ae909 precedes
the low-word mode check at 0x44ae911. Child returns at 0x44aeb21 enter
a signed fold with JO to 0x44aeb60. R12 survives through 0x44aee44.
Membership calls at 0x44aeba3 and 0x44aec94 use different predicates.
The leader product at 0x44af081..0x44af0fa rejects nonfinite magnitudes
by zeroing, truncates with saturation and scales. Unsigned carry at
0x44af107 can report even for negative delta, before the leader floor.
Above the floor, a positive integer denominator scaled by 1e6 is always
above the checked division minimum and the quotient finite. Equality
with 0.05 passes at 0x44af295. Availability precedes the negative panic
and unsigned JAE at 0x44aec12. Shortfall logs 0x34 then writes 0x2d.

Runtime logs: offline.log contains Capstone bytes, FDEs, relocation slots,
representative fixtures, counts and raw comparison hashes. The independent
tools/vault_move_115.py instruction evaluator follows the predicates and
division, with amount, availability, movement, diagnostics and settlement
stubbed. Compare ordered lookup keys, reports, availability, log, rejection
or panic and the saved settlement argument. No captured code execution.
Rust receives membership results as inputs and assumes valid ordered
children and logical map. Native container layout, panic payload, helper
side effects and post-debit behavior remain outside this comparison.

Test results: tests.log pins the source and tools. Both rustc 2021 builds
at opt-level 0 and 3 match 3072/3072 including 473 admitted. Mutating
mode width, saturation, availability and leader equality yields 370, 314,
188 and 38 differences respectively. No masks or compiled identity claim.
No gate or registration requested. Next connect both indexed snapshots
across the signed context balance stores.

## Reproduce from repository root

```sh
set -eo pipefail
p=research/work-items/RE-001-node115-vault-weight-update
q=$p/transfer-admission
d=src/node115-vault-weight-update
PYTHONPATH=tools python3 -B $q/replay.py | sed 's/ *$//' | diff - $q/offline.log
cargo test --locked --offline --manifest-path $d/Cargo.toml -q
cargo test --locked --offline --release --manifest-path $d/Cargo.toml -q
python3 -B $p/verify.py
sha256sum -c $q/MANIFEST.sha256
```
