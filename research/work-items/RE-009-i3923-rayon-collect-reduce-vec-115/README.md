# RE-009 (#3923) rayon CollectReducer::reduce and two drops for a Vec<Option<E>> collect

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result (check.log)

| Target | Function | Bytes | Outside relocations | CFI | LSDA |
|---|---|---:|---:|---|---|
| 0x3657f90..0x3658178 | rayon 1.10.0 <CollectReducer as Reducer<CollectResult<T>>>::reduce, T = Vec<Option<E>> | 488 | 428/428, 15 fields | 16/16 rows | 52 bytes raw-equal |
| 0x36d3e10..0x36d3f50 | core::ptr::drop_in_place::<CollectResult<Vec<Option<E>>>> | 320 | 288/288, 8 fields | 16/16 rows | 36 bytes raw-equal |
| 0x36cf2f0..0x36cf3d2 | core::ptr::drop_in_place::<Vec<Option<E>>> | 226 | 202/202, 6 fields | 24/24 rows | 28 bytes raw-equal |

Raw-equal bytes: 433 + 290 + 205 = 928 of 1,034; every other byte is inside a relocation field.

Registered here: 0x3657f90 and 0x36cf2f0 (2 windows, 714 bytes, 638 raw-equal). 0x36d3e10 matches too but was
registered first on main as node115-i3917-error-row-slice-drop-36d3e10 (drop of a [Vec<Option<Error>>] slice, the
same code); it is listed in withdrawn.json and not registered by this packet. That packet names the element an
error row, which agrees with the 0x70-byte, 0x1a2-niche layout used here.

## What the source is

rayon/src/lib.rs is a stand-in crate: E is a repr(C, align(8)) struct of 0x70 bytes whose first field is a
repr(u16) enum with 418 variants, so Option<E> uses tag value 0x1a2 as None, as #115 does (cmp word [r12], 0x1a2).
E has a Drop impl that calls one inline(never) function; #115 calls 0x3d8d370 (842-byte FDE, a jump-table drop of a
large first-party enum) at the same sites. The real element type is not established: the stand-in only reproduces
its layout and drop interface. Callee 0x3d8d370 and the sdallocx body are not claimed.

Build: cargo +1.95.0 build --release --offline --locked, rayon 1.10.0, rayon-core 1.12.1, tikv-jemallocator 0.6.0,
opt-level 3, overflow checks, 16 codegen units, ThinLTO, staticlib (same profile as
research/work-items/RE-005-node115-collector-bridge-helper, whose check.py this one is adapted from).
The registry crates must be in the cargo cache (offline build).

## Owner

0x3657f90 is called from the rayon bridge_producer_consumer::helper instance at 0x3ec1b80 (call at 0x3ec1d85),
registered as foundation / vendored-crates. The two registered windows are component foundation;
reduce as vendored-crates (rayon), the Vec drop as rust-core drop glue.
0x36cf2f0 was registered on main as node115-dcopy-36cf2f0 (a differing-callee copy of 0x22fc7f0); this compiled
window replaces that entry.

## Reproduce from repository root

    d=research/work-items/RE-009-i3923-rayon-collect-reduce-vec-115
    python3 -B $d/check.py | diff - $d/check.log
    python3 -B $d/check.py --write   # rewrites bodies.bin and records.json
    cd $d && sha256sum -c MANIFEST.sha256

offline.log records the commands and outputs of the run behind these numbers.
