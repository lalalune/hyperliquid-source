# RE-010: single-asset group selectors, allocator experiment

Component action-dispatch, Issue #3924. Original base 43be5aa8f9; resumed
and independently reproduced on 2a79462134.
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses only; no captured executable ran.
Owned functions: 0x50d6980..0x50d6aa7 and 0x50d6ab0..0x50d6bd7.
Both FDE starts are below 0x51c1890. No window registration or gate change.

## Observations

The group routers call these functions at 0x4d90d1d and 0x4d90ebd.
Both functions are 295 bytes. They project spot metadata at context +0x90,
but project DEX state at +0x7c0 and +0x1330 respectively. They call the
classifier through GOT slot 0x64e5b38, with RELATIVE destination 0x46aac00.
Classifier success has tag 0x1a2. The spot branch stores error 0x174.
The perp branch divides the returned index by 10,000 (multiply by
0x346dc5d63886594b, high half shifted right 11) and calls 0x51d20f0.
Normal and exceptional cleanup both call 0x5242f10. Exception propagation
uses _Unwind_Resume at 0x63f0a50 and the cleanup panic GOT slot 0x64df4c0.
The target helper FDE extents and hashes are retained in records.json.

## Experiment and limits

main.rs reuses the repository-authored MIT asset-scopes reconstruction.
The primary build retains tikv-jemallocator 0.6.0 as global allocator.
The `system-control` build disables that declaration, solely as an
experimental control. It is not a proposed node allocator profile.
Both use rustc 1.95.0, edition 2021, opt-level 3, checked overflow, thin LTO,
16 CGUs, the existing classifier's 256-CGU profile, and --emit-relocs.
Two independent builds use fresh target directories and empty CARGO_HOME.
All dependencies are vendored/path-patched and Cargo.lock is retained.

The jemalloc candidate has a different extent. The system control has
the target caller extent, but its helper bodies differ: BTreeMap insertion
is 301 bytes versus 351, and drop is 637 versus 730. The second target
also has a different context projection. Exact per-candidate results,
unmodified compiled bodies, relocation metadata and resolved compiled
symbols are preserved in records.json. These are negative results, not
masked-twin matches. No compiled operands are replaced with target data.
The helper implementations, original inlining/CGU context, full error
layout, data and unwind closure remain unresolved.

The verifier checks all six call fields and both target dynamic GOT
relocations. Mutation controls alter each call, both context projections,
the division multiplier/shift and the spot error. Offline tests additionally
reject exchanging the contexts, corrupting the recorded compiled body,
redirecting compiled call fields, changing relocation kinds and changing target
call opcodes. Seven offline Python tests and three Rust tests pass.
The reused Rust tests exercise empty collections, deduplication, invalid
assets and row-count boundaries; they are source tests, not target execution.

Next: recover the compilation context that keeps the jemalloc BTreeMap
insert out of line, then compare the classifier, insert and drop destinations
before attempting either registration. Passing the system-control caller
comparison alone is insufficient.

## Reproduce

Python 3.12, pyelftools, GNU objdump 2.42, rustc 1.95.0.

```sh
python3 -B research/work-items/RE-010-node115-dispatch-low-single-asset-audit/verify.py --rebuild
python3 -B -m unittest -v tests.test_dispatch_low_single_asset_audit_115
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-010-node115-dispatch-low-single-asset-audit/Cargo.toml
```

See offline.log for actual check outcomes, including the preserved interrupted
run. On resumed base 2a79462134, `make doctor`, `make verify` and
`make reproduce` pass. `make catalogue-check` reports a stale
`research/catalogue/components.json`; no registry, component or progress input
was changed by this packet. Full repository testing is reported separately
from the seven focused controls and three Rust tests; no full-suite pass is
claimed.

2026-12-22: the shared classifier lib (dispatch-low-asset-scopes/lib) includes RE-004 harness files, which since f67f0d4da0 call crate::spot_meta; lib.rs now includes spot_meta.rs too, so the lib builds again. The packet was regenerated with verify.py --rebuild --write: linked addresses and ThinLTO symbol hashes moved, every count of equal bytes outside relocation fields is unchanged, and raw-equal counts changed only where a relocation field now happens to share a byte with the node (offline.log).
