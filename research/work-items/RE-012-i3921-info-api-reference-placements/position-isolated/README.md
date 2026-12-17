# RE-012 #3921 Info API isolated position helper

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision d79895682f2e2895d069b725b78213bbd731449f. Component info-api.

## Evidence

Change types: non-ui
Runtime logs: [target disassembly, sources and offline comparisons](offline.log), [Rust tests and regressions](tests.log).
Proof of change: PositionContext::project_isolated removes both supplied numeric helper inputs for nonzero mode with a ready empty or singleton account map. This joins the context, tier selector, stored position, second margin calculation and candidate price scan. The caller's mark has already passed the sign and index checks. No assumption of equal stored and displayed positions.

At 0x2f065fd the map starts at group +96. In 0x4716be0 a zero count returns null. With one entry, the SIMD compares at +128 and +144 cover all 20 bytes. The map returns the entry base on equality. At 0x2f06602 guard inspection precedes the conditional fallback to 0x64fda80 even on a hit. SETNE passes 1 for nonzero mode. EDX/RDX carries the asset, ECX is 2, R9 is group +328 and the stack argument is the group.

In 0x3beb700 the sentinel selects a tree with 64-byte values, u64 keys at +712, u16 count at +802 and children at +808. RSI starts at -1. After i+1 comparisons the negative stride accumulator selects offset 64*i. Otherwise 0x455cb20 searches sorted runs split at the capacity boundary, choosing the wrapped run on equality with slot zero. The caller checks the hit and logical index before taking the value at slot +8. Both paths return zero on absence. On hit the copied 64 bytes and mark from group +336, indexed by asset modulo 10000 with stride 96, reach 0x448b800 via 0x64e95d8.

Jump table entry 2 at 0x7cf4cc+8 leads to 0x448b890. This selects tiers with the stored +56 key and calls 0x38b54b0 with the magnitude of the checked stored product. Stored mode 1 adds +8 with signed saturation. The helper consumes the signed sum at output +8 and requirement at +40, ignoring the nonnegative value at +16. It subtracts with signed saturation. A different stored mode reaches the diagnostic via 0x3beb949. Assume normal return of saturation diagnostics. Cross mode, multiple accounts, initialization, malformed snapshots and diagnostic behavior remain boundaries. Assumes sorted unique keys, complete arrays and stable snapshots.

Test results: 322/322 fixtures matched at each optimization level, including 298 normal nonflat outputs compared by product, balance, margin and price bits or absence. Inputs include all six live wrapped ring positions, both leaves and internal equality, per-byte key faults, default hit, absent asset, invalid tree count, cycle, multiplication overflow and saturated sums. The initial Python oracle omitted the final signed clamp at 0x2f06805/0x2f06921. Case 0 produced bits 4802630091793404433 versus initial expectation 4802630091793405457. Retained the incorrect formula as a negative control. Rust needed no arithmetic change. All 34 focused tests passed and four prior comparisons retained their output hashes.

## Reproduce

From repository root with work/ present. FDE bounds, raw VA bytes (text file offset VA minus 4096), one-bit corruption checks, relocations, tool versions and source hashes in offline.log. Reuses the sibling position-store-ring comparison harness with this check.rs and opt levels 0 and 3. No dependencies or lockfiles changed.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_TARGET_DIR=$PWD/work/info-target
p=research/work-items/RE-012-i3921-info-api-reference-placements
python3 -B "$p/position-isolated/replay.py"
for crate in node115-risk-candidate-scan info-api; do
 cargo test --locked --offline --quiet --manifest-path src/$crate/Cargo.toml -- --test-threads=1
done
for t in position-store-tree/compare position-store-ring/compare position-caller-scan/replay position-context/replay; do
 python3 -B "$p/$t.py" | tail -2
done
cargo clippy --manifest-path src/info-api/Cargo.toml --offline --locked --no-deps --quiet -- -D warnings
make verify catalogue-check
```

Only independent Rust executed. No compiled placement, normalization, native execution or full gate request. Next trace 0x4717440 and 0x3ee6740 for larger account maps.
