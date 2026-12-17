# RE-012 #3921 Info API tree candidate rows

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 98ed359969fd7466b1fce253727d47ff5aaa9bbf. The prior ring-only collector lacked the alternate branch. Independent src/node115-risk-candidate-scan/tree.rs now visits internal entries as well as leaves and feeds rows.rs.

## Evidence

Change types: non-ui
Test results: [20 focused tests](tests.log) passed. Both builds matched all 42863 projected rows across 32 trees and rejected two inconsistent child links. Restricting to leaf keys loses entries in all 24 multilevel fixtures. Heights 0 through 3, root lengths 1,2,5,11 and two value seeds exercise multiple ascents and signed payloads.
Runtime logs: [static bytes, FDEs, hashes and six bit flip controls](offline.log).
Proof of change: NEG overflow at 0x2f06442 selects the descriptor with first word 2^63. Root +8 determines iterator state and whether count +24 is read. Height +16 and root seed both cursors. See sibling position-ring-rows for collector entry, second cursor skip and consumer. In 0x2f07550..0x2f07754 the first cursor decrements remaining count, descends via +0x1c8 and compares index with u16 length +0x1c2. Exhaustion climbs via parent +0x160 using u16 edge +0x1c0. A parent key advances the saved cursor through its right child (+0x1d0 + 8*i), descending left to a leaf. Return registers at 0x2f07701 address key +0x168 + 8*i and value +32*i. Both arrays fit eleven entries. The continuation at 0x2ee4dc0 and second cursor at 0x2ee5013 repeat these offsets.

The Python oracle follows saved leaf/index and parent links. Rust uses an explicit stack and validates incoming edges. Balanced populated trees, stable node resolution and valid count assumed. Local height, link, occupancy and slice checks are defensive. No malformed native behavior inferred. Unrolled depths eight and above untested. Next connect both representations to the position scan from the resolved descriptor.

## Reproduce

Run at this packet's commit from the repository root on Linux x86-64 with work/ present. The replay uses position-scan-base/replay.py for digest checks, disassembly and rustc --edition=2021 at opt levels 0 and 3. Text VA minus 4096 gives file offsets. Tool versions and window hashes are in the log. Cargo locks unchanged. Only independent Rust runs.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_TARGET_DIR=$PWD/work/info-target
python3 -B research/work-items/RE-012-i3921-info-api-reference-placements/position-tree-rows/replay.py
for crate in node115-risk-candidate-scan info-api; do
    cargo test --locked --offline --quiet --manifest-path src/$crate/Cargo.toml -- --test-threads=1
done
make verify catalogue-check
```

Static comparison only. No masks, compiled identity, allocation or diagnostic equivalence, runtime comparison, registry or gate request.

Concurrent 5d41e4e62 pinned the previous scan lib.rs in RE-012-position-integer-115/candidate. Verification initially failed on that digest. Ran python3 -B research/work-items/RE-012-position-integer-115/candidate/check.py and compared with its offline.log. Only line 9 changed from 6792013e4c524d9030918f6521d9da0d3c4ff11cf4fb06d44d35dba1e4ec4ccd to 0fcac5e296254926c121f6bb60118047d925b3a0ca51367f4764ee609904cae1. Updated only the live manifest entry. Historical log retained.
