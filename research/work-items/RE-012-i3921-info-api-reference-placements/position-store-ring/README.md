# RE-012 #3921 Info API position tier store

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7fb21303ce6dcf81776465a86ea0d38a5770512b. src/info-api/src/position.rs exports store.rs. caller.rs shares its deferred row lookup between supplied and resolved selection. The logical node115-perp-tier-selector and clearinghouse margin resolver provided leads. This implementation projects raw snapshot addresses through the price caller independently.

## Evidence

Change types: non-ui
Runtime logs: [target and differential](offline.log), [focused tests](tests.log).
Test results: 23 tests and make verify catalogue-check passed. Both rustc builds matched 2895/2895 cases. 1205 four-word hits continued to exact margin and binary64 price bits. 1636 misses, 50 initialization boundaries and four malformed snapshots stopped. Every case also bypassed selection with helper disabled.
Proof of change: Previously the caller needed supplied selector output even for ready built-ins. At ELF VA 0x2f0641d the position dword +56 becomes EDX and RCX becomes RSI for slot 0x64e6dc0. The relocated selector 0x3c43150 returns four words. Stack +0x178 supplies the descriptor pointer. Unsigned keys below 50 with zero guard select [1,0,0x64fb8f0+32*key,context[+88]]. The file guard is 3, and the base initially relocates to 0x38dfb50. A nonzero guard reaches the indirect call at 0x3c432d9. Ready contents in these tests are synthetic, including index zero.

For other keys with non-MIN capacity, 0x3c4322c passes context+48 to 0x4556c50. Its two sorted spans split at physical wrap. Comparing physical key zero with the query chooses the run, with equality returning the first wrapped index. On success AL bit zero clears and RDX is logical. 0x3c43249 wraps head+index once, scales by 72 and adds 8. The common tail loads value offsets 8,16,56 and takes the address at +24. Rust searches the corresponding physical span directly. Assumes unique increasing unsigned keys, canonical head and valid stable storage. Diagnostics stop at 0x3c432e7. Malformed lengths and truncation are local refusals.

Python constructs a logical dictionary before search, with capacities 1..9, every canonical head and length, poisoned slack, high-bit keys and misses. Synthetic one-row descriptors exercise sibling position-caller-scan arithmetic with fixed inputs. The replay shares position-scan-base inspection. Context resolution, lazy initialization, helper computation and display remain open. Next resolve custom MIN-capacity tree selection.

## Reproduce

From repository root on Linux x86-64 with work/ present. Versions, source hashes, VA disassembly (text file offset VA minus 4096), relocations, FDEs and exact comparison digests in offline.log. Each pinned text range rejects a one-bit change. Only independent Rust runs. No dependencies or lockfile changes.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_TARGET_DIR=$PWD/work/info-target
python3 -B research/work-items/RE-012-i3921-info-api-reference-placements/position-store-ring/compare.py
for crate in node115-risk-candidate-scan info-api; do
    cargo test --locked --offline --quiet --manifest-path src/$crate/Cargo.toml -- --test-threads=1
done
make verify catalogue-check
```

Static semantics only. No normalization, compiled byte identity, native runtime, diagnostic or full gate claim. No registry change requested.
