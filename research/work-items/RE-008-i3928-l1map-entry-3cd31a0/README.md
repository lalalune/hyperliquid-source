# RE-008 node 115: preserve the unmatched L1Map::entry at 0x3cd31a0

Status: **unmatched; no registration and no gate credit.** This packet records one bounded candidate for issue #3928 against Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, based on source commit `868ea85f64ca914ece1f4f99e0d2dc117d4a082f`.

The question is whether the established independently authored `L1Map` implementation, with a nested-map value layout and a direct inner-entry codegen user, reproduces the complete FDE `0x3cd31a0..0x3cd354c`. It does not. The candidate is retained as a negative result and as evidence for the remaining tree-entry/codegen closure; it is not presented as target equivalence.

## Binary observations

`verify.py` authenticates the target digest, derives the FDE extent and LSDA from `.eh_frame`, checks the instruction anchors and direct xrefs, disassembles the entire body with Capstone, and rejects a corrupted demotion anchor. [target.asm](target.asm) is the unnormalized target disassembly; [records.json](records.json) contains the asserted observations.

* FDE: `0x3cd31a0..0x3cd354c`, **940 bytes**, 239 instructions, LSDA at `0x2ff960`. Target body SHA-256: `52d61d96091cb90f35755b1214124a74396680a5154d0f6ef6474836beae6db7`.
* One direct rel32 caller: `0x366f7e0`, inside FDE `0x366f430..0x366f8ff`. No `R_X86_64_RELATIVE` slot targets `0x3cd31a0`.
* The compact outer rows are **72 bytes**: a 20-byte key, four bytes of padding, and a 48-byte value. The target compares the key tail at `0x3cd342a` and computes the outer allocation stride at `0x3cd33c0`.
* Cleanup at `0x4532720` shows 16 plain value bytes followed by a nested `L1Map` at value offset 16. Its nested compact rows are **48 bytes**. The cleanup anchors are `0x453273e`, `0x453277c`, and `0x45327d6`.
* An occupied result demotes the large representation below length 32 (`0x3cd31ca`). A vacant result promotes above length 63 (`0x3cd3296`); an occupied hit does not promote.
* The large-representation search is a direct call to tree entry **`0x35bf030`** at `0x3cd340a`, not an inlined search.

The layout stand-in is:

```rust
type Value = ([u64; 2], L1Map<u64, [u64; 5]>);
type Map = L1Map<[u8; 20], Value>;
```

This gives the observed 72-byte outer rows, 48-byte values, nested map at value offset 16, and plain 48-byte inner rows. Original node field names and types remain unknown. The direct inner-entry user in `users.rs` is codegen context only: it reproduces the target's out-of-line slice-cleanup strategy but does not establish another target FDE or a source-level caller relationship.

## Candidate and exact comparison

The build reuses `src/node115-base/src/l1_map.rs` verbatim; `verify.py` checks its digest. `candidate.rs` and `bridge.rs` are byte-identical to the independently authored MIT files in `RE-008-node115-l1map-entry-layouts`. The compiler is rustc 1.95.0, edition 2024, opt-level 3, overflow checks enabled, cdylib, ThinLTO, 16 codegen units, and save-temps, with the edition-2021 bridge rlib. The complete flags and all source digests are in [records.json](records.json).

Two clean builds produced identical code, relocations, LSDA, and disassembly. The selected candidate symbol has local `T` binding and SHA-256 `964ae8c01487e29a2ca6ff082b83cc14ebdf36996f0e4c484b84a254bfdcb69c`.

| Measure | Result |
| --- | ---: |
| Target extent | 940 B |
| Candidate extent | 1,004 B |
| Candidate minus target | +64 B |
| Raw-equal bytes in the 940-byte overlap | 79 |
| Raw-equal prefix | 13 B |
| Non-relocation differences in the overlap | 820 |
| Candidate relocation fields | 14 |
| Candidate LSDA | 64 B; not equal to target bytes |
| Credited FDEs / bytes | 0 / 0 |

[candidate.hex](candidate.hex), [candidate.asm](candidate.asm), and [records.json](records.json) preserve the raw candidate and all comparison offsets. Relocation fields are excluded only from the reported non-relocation difference count; raw overlap and extent mismatch are reported separately. No relocation, call-target, or callee equivalence is claimed.

The candidate reproduces the nested layout, two slice-cleanup calls, demotion/promotion behavior, and panic-cleanup structure. Its decisive remaining mismatch is that it **inlines tree search with `memcmp`**, whereas the target calls `0x35bf030`. A forced non-inline wrapper was explored and discarded; it did not establish a match. Callee closure and the original source types remain unresolved.

## Boundary and corruption controls

Only the independently authored Rust test binary is executed. The captured node is read as bytes and is never run. [behavior.log](behavior.log) records **11 passed, 0 failed**: eight packet tests plus the three existing `L1Map` unit tests.

The tests cover 0/1-row and 31/32/33 demotion boundaries, 63/64/65 promotion boundaries, occupied hits without promotion, insertion and key uniqueness, wrapped `VecDeque` storage, duplicate occupied entries, and the observed 72/48-byte layout strides. `verify.py` also proves that:

* flipping candidate byte zero is detected at comparison offset zero;
* corrupting target anchor `0x3cd31ca` is rejected;
* replacing the layout with `(String, String)` produces a rejected 905-byte candidate with 821 non-relocation differences.

These tests validate the stand-in's behavior and the checks themselves; they do not turn the unmatched machine code into a match.

## Reproduction and limits

```sh
python3 -B research/work-items/RE-008-i3928-l1map-entry-3cd31a0/verify.py
(cd research/work-items/RE-008-i3928-l1map-entry-3cd31a0 && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates the recorded candidate, disassembly, behavior log, and records only after all checks pass. Running without `--write` additionally rejects stale records. [offline.log](offline.log) preserves tool versions and verifier output. [MANIFEST.sha256](MANIFEST.sha256) covers every packet file except itself.

No window was registered, no generated progress or gate was credited, and no captured node/visor execution, networking, chain action, key, or paid sync was used. This packet does not claim a full node build, whole-function match, full repository test run, or hosted CI result.

## Repository checks at the source base

`make doctor` reported `analysis_ready: true`, rustc 1.95.0 available, and no captured binaries executed. In `make verify`, artifact digests/signatures and all 39 imported files passed before `tools/verify_packets.py` stopped on the pre-existing digest mismatch `../RE-001-i3914-l1-shared-unwind-rebuilt/verify.py`. The combined `make verify catalogue-check` stops at the same mismatch.

`make catalogue` and a separate `make catalogue-check` both fail in existing `research/byte-windows.json` validation with `ValueError: Relocation record belongs to another window`. A control run with this new packet temporarily absent also exited 2, so the catalogue blocker is not introduced by this packet. Neither command generated repository drift. These unrelated files and registry records are deliberately not modified here.
