# RE-007: node #115 oracle price-average batch 0x447f950 (risk)

- **Component**: risk (issue #3916; research/components.json puts oracles under risk)
- **Target**: Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- **Window**: complete .eh_frame FDE `0x447f950..0x447fab8` (360 B), unregistered before this packet
- **Crate**: `src/node115-risk-average-samples` (workspace hl_avs_l1 + hl_avs_bin, tikv-jemallocator 0.6.0 global allocator, vendored in-repo)
- **Build**: rustc 1.95.0, opt-level 3, overflow-checks, lto = thin, codegen-units 256 for hl_avs_l1, `-C save-temps -C symbol-mangling-version=v0`; post-ThinLTO object compared
- **Claim status**: the byte comparison and the CFI comparison are observations from committed output; all names, field meanings and the source shape are inferences. No gate changes.

## Result (observed, offline.log)

1/1 complete FDE relocation-qualified: 360 B built = 360 B target, 337 raw-equal bytes, 24 relocation-field bytes
(6 fields), **0 non-relocation differences**. Not raw-equal: the call and GOT fields are unresolved relocations in the
built object.

Every masked field is checked to select one node #115 address per built symbol, and each call symbol must select its
recorded target (verify.py EXPECTED_CALLS):

| Field | Built symbol | Target address | Owner |
| --- | --- | --- | --- |
| +0xdf call | L1Map::entry (stand-in) | 0x3cd4600 | fp-foundation window node115-fp-foundation-map-lookup-3cd4600 |
| +0xe7 call | Entry::or_default (stand-in) | 0x3f15ab0 | fp-foundation window (48-byte value, f64 default 30.0) |
| +0x10f call | Average::update (stand-in) | 0x4525f90 | assets lane RE-004 i3908-b9 average::update |
| +0x12e, +0x15c GOT call | _rjem_sdallocx | slot 0x64df4a0 -> 0x635de30 (R_X86_64_RELATIVE) | tikv-jemalloc-sys window |
| +0x164 call | _Unwind_Resume | 0x63f0a50 | dependency |

The three callee bodies are stand-ins and are **not** claimed here. Only 0x447f950 is credited.

Unwind (unwind.py, observed): the DWARF CFI program of the built FDE equals the target FDE outside the LSDA
pointer value (both 4 bytes) and trailing DW_CFA_nop padding (target 2, built 6).

Exception table (2026-12-24, observed with tools/unwind_compare_115.py, offline.log): the stand-ins for 0x3cd4600
(entry) and 0x4525f90 (update) used to be inferred nounwind, so the built call-site table left out the calls at +222
and +270 ([(227, 8, 321, 0), (235, 125, 0, 0)] against #115 [(208, 67, 321, 0), (275, 85, 0, 0)]). Each stand-in
now has a black_box guarded panic, so it may unwind as the real callees do. The built table now equals #115
(sites, types, personality, CIE); the code of 0x447f950 is unchanged (same verify.py result). The record differs only by
the end-of-object DW_CFA_nop padding (RE-007-i3916-risk-unwind-records: padding). Inference: the real entry and
update can panic (their bodies are not modelled here).

## Observed semantics (target disassembly)

Arguments: rdi = owner, rsi = &now (12-byte date-time), rdx = Vec<(u64, u64)> by value. For each 16-byte element
(asset, px): an inlined BTreeSet<u64> search over the root at owner+0x4c8 (height +0x4d0, keys at node +0x8, len
u16 at +0x62, edges at +0x68). If the asset is present, the element is skipped. Otherwise 0x3cd4600(out, owner+0x238,
asset), then 0x3f15ab0(&entry) returns the value pointer, then the 12-byte now is copied to a stack slot and
0x4525f90(value, &copy, px, asset, owner) is called. The Vec buffer is freed with sdallocx(ptr, cap*16, 0) on both the
normal and the unwind path.

## Inferences and modelling assumptions

- Source shape: `for (asset, px) in samples { if self.excluded.contains(&asset) { continue; } self.averages.entry(asset).or_default().update(*now, px, asset, &self.meta); }`.
- `*now` by value: the target copies the 12 bytes before each update call. With a `&Time` parameter the copy disappears; with a by-value parameter whose address escapes in the callee (the real update passes it to the chrono GOT call) it is kept.
- `#[repr(C)] Prices` pins the observed offsets (meta +0x0, averages +0x238, excluded +0x4c8); the real field order and the 0x58..0x238 and 0x278..0x4c8 contents are unknown.
- The stand-in callees are crate-private (`fn, not pub fn`): exported `pub fn` stand-ins compile to GOT calls (6-byte `call [rip+X]`), 363 B. `or_default` lets its Entry pointer escape so LLVM does not promote the by-pointer argument to scalars (367 B otherwise).
- Owner identity (which oracle struct holds these fields) is unknown; there is no direct caller in .text.

## Negative results kept (offline.log)

Build variants before the final one: pub stand-ins via GOT (363 B), `&Time` update parameter (342 B, copy elided), private
`or_default` without escape (367 B, argument promoted).

## Replay

```sh
p=research/work-items/RE-007-node115-risk-average-samples
python3 $p/verify.py --rebuild --report
python3 $p/unwind.py
python3 $p/experiments.py
python3 -m unittest tests.test_risk_average_samples_115
(sha256sum -c $p/MANIFEST.sha256)
```

Nothing here executes the captured node.
