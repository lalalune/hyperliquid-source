# RE-012 #3921 Info API custom tier store tree

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision dcd6be2ec65bdf87a25ea5bd93deba606d9e0017. Independent src/info-api/src/position/store.rs. The logical contract in RE-001-perp-tier-selector-115 was a lead. Here the outer raw tree returns the address of the inner descriptor to the position caller.

## Evidence

Change types: non-ui
Runtime logs: [static comparison](offline.log), [focused tests](tests.log), [previous caller and selector checks](regression.log).
Test results: 24 focused tests passed. Both optimization levels matched 568/568 cases, with 279 four-word hits extending through margin and exact price bits, 279 diagnostics and 10 malformed snapshot stops. Prior ring and caller comparisons retained 2895 and 9816 matches respectively. On dcd6be2ec make verify passed and catalogue-check reported stale README.md. The same [failure](catalogue.log) persisted after fast-forward to 9409e05d0012c3fcdb67feb25b641f46ee19367e with no changes to either crate or this task family. No shared files edited.
Proof of change: Previously every custom tree stopped at SelectionStop::Tree. In the selector reached through 0x2f0642b, NEG overflows only for context +48 equal to 0x8000000000000000. At 0x3c4319d the root comes from +56. Null reaches 0x3c432e7. RCX holds height from +64. The search reads a u16 at node+0x2f6, starts RSI at -1 and compares unsigned EDX with dwords at +0x2cc+4*RSI, starting at +0x2c8. SETA/SBB encodes greater/equal/less as 1/0/255. After i+1 comparisons R9 is -64*(i+1). Equality at 0x3c4326b therefore uses node+64*i. Common output takes words +8,+16, address +24 and word +56. A miss uses the first greater index or count, subtracts one from height and takes the diagnostic on borrow. Otherwise +0x2f8+8*index supplies the next node.

Python builds the expected map during in-order insertion. Heights 0..2 cover empty and full leaves, all 12 edges of a full root, high unsigned keys, alternating inner rings and trees, and root hits with all child pointers cleared. The shared position-store-ring/check.rs also checks disabled bypass. Null child, short header, oversized count, repeated node, truncated edge, unresolved address and excessive height are local snapshot controls. 11 keys fit before the count. Stable balanced storage and sorted unique keys assumed. Only the path is required. Neither validation of unrelated subtrees nor native behavior for corrupt inputs is claimed.

Uses sibling position-store-ring/compare.py for target checks and fixed price inputs. To reproduce regression.log run python3 -B on position-store-ring/compare.py then position-caller-scan/replay.py under this same task family and take the last two lines of each. Next trace the selector context and the 0x3beb700 helper inputs. Cold initialization and response display are open.

## Reproduce

From repository root on Linux x86-64 with work/ present. Versions, source hashes, VA disassembly (text file offset VA minus 4096), relocations, FDEs and exact comparison digests in offline.log. Each pinned text range rejects a one-bit change. Only independent Rust runs. No dependencies or lockfile changes.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_TARGET_DIR=$PWD/work/info-target
python3 -B research/work-items/RE-012-i3921-info-api-reference-placements/position-store-tree/compare.py
for crate in node115-risk-candidate-scan info-api; do
    cargo test --locked --offline --quiet --manifest-path src/$crate/Cargo.toml -- --test-threads=1
done
make verify catalogue-check
```

Static semantics only. No normalization, compiled byte identity, native runtime, diagnostic or full gate claim. No registry change requested.
