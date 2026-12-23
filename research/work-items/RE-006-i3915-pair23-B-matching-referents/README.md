# RE-006 #3915 · Per-maker call targets, cleanup and book lookup

- Component ID: `orderbook`. Static observation for Linux x86-64 node #115, ELF virtual addresses.
- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source and registry reference: `979e2fa219541d989738686f494d3d5c00d0d557`.
- Question: Do the two 2,415-byte maker steps reach the same callbacks and cleanup paths? Where does the 4,188-byte step differ? Can changing allocator placement recover the smaller book lookup?
- Claim: three target-to-target comparisons, a call and unwind map, and a negative Rust code generation result. No new registered window or gate is requested.

## Reproduce

Run from the repository root with the authenticated ELF and `work/index/node-115-fde.tsv` from `make fde-index`. The historical registry check needs the reference Git commit above. The selected table rows locate CIEs and FDEs. The verifier re-parses the records and LSDA pointers directly from the ELF. The Python programs never execute the target or a linked probe.

Recorded on macOS arm64 with Python 3.12.14, Capstone 5.0.7, pyelftools 0.33, GNU ar 2.47.20260726 and rustc 1.95.0 (59807616e, LLVM 22.1.2) with the x86_64-unknown-linux-gnu standard library installed. Use GNU ar on PATH. The Rust probe creates isolated temporary files and may warn about the unused storage field of Book.

```sh
set -e
p=research/work-items/RE-006-i3915-pair23-B-matching-referents
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff -u "$p/offline.log" -
python3 -B "$p/registry.py" | diff -u "$p/registry.log" -
CARGO_BUILD_JOBS=1 python3 -B "$p/bookrefs.py" | diff -u "$p/bookrefs.log" -
```

The packet reads the repository's MIT `tools/foundation_lsda_call_site.py`
(`9db76a46aa18247f4673ea061dc840a855ff162e10263a874681a22d56920b3f`).
The default check requires exact equality to [evidence.json](evidence.json).
Only `verify.py --write` regenerates that file.

## Evidence

The [earlier pair walk](../RE-006-node115-engine-copy/README.md) allowed jump and RIP differences. Here each internal jump must retain its instruction bytes and remain local. For each changed instruction, the raw encodings, operand class and referents are in `pairs.*.differences`. Every differing RIP operand must still point at the exact same VA. Direct calls must reach the identical VA or one of the compared helper pairs below. Seven specified instructions use layout fields increased by precisely 0xb70. Five are in the maker, two in its second helper. One of the five is the immediate in `add rax,0x7d8` at 0x5912166. The remaining six are displacements. The script re-reads signed disp32 from the bytes, including 0x57ccdf3 where Capstone reports width two for the prefixed `66 0f 62 0d` instruction.

| First and second entry | Instructions each | Equal raw bytes | Changed instructions | Same RIP / direct callee / layout |
|---|---:|---:|---:|---:|
| 0x5911dd0 and 0x5912740 | 445 | 2,317/2,415 | 49 | 30 / 14 / 5 |
| 0x50bdcd0 and 0x50be0f0 | 234 | 1,031/1,048 | 9 | 7 / 2 / 0 |
| 0x57ccb40 and 0x57ccf00 | 214 | 897/957 | 30 | 20 / 8 / 2 |

The two calls at 0x591241b and 0x5912435 switch from the first to the second 1,048-byte helper. At 0x50bddaf the helper switches its callee to the second 957-byte body. All other direct calls in the paired bodies retain the same target. The CIE VA and FDE instruction bytes after augmentation agree within each pair. The LSDA header and complete call-site table agree wherever present. The 1,048-byte helpers have no LSDA. This compares exception metadata through the call-site table only.

The [raw records](evidence.json) retain 35, 35 and 38 calls respectively in the three complete maker FDEs, with instruction VA, bytes, direct VA or relocated slot and covering call-site table index when present. Each engine calls its step twice. Six register calls in the two smaller makers load the callee-saved r15 from 0x64df508. This slot imports `memcpy`. The verifier checks the last write to r15, straight-line sequence and absence of direct branch and landing-pad entries after the load. The three makers' two distinct Location records for the unwrap both reference 0x436955, `l1/src/book/book/impl_insert_order.rs:744:91`.

### Paired margin and exceptional exits

In each case the call reaches 0x4486790 via R_X86_64_RELATIVE at 0x64e4f70. Call-site table index 6 selects a nonzero cleanup pad. The first operation after saving the exception passes the following stack record to a drop helper. The [fill-margin analysis](../RE-010-node115-exchange-perp-fill-margin/README.md) identifies the normal-path result. Cleanup names are inferred from call arguments and the [perpetual record drop](../RE-010-i3919-exchange-record-pair/README.md).

| Engine → step | Margin call | Landing pad | Candidate slot → helper | Later cleanup → resume |
|---|---|---|---|---|
| 0x5901dd0 → 0x5911dd0 | 0x591256e | 0x591269e | rsp+0x660 → 0x5b118c0 | 0x594a010 → 0x63f0a50 |
| 0x5909b30 → 0x5912740 | 0x5912ede | 0x591300e | rsp+0x660 → 0x5b118c0 | 0x594a010 → 0x63f0a50 |
| 0x23ebea0 → 0x23f5460 | 0x23f6264 | 0x23f642c | rsp+0x618 → 0x23007c0 | 0x242c8e0 → 0x63f0a50 |

After the candidate cleanup, a size check can skip the call through 0x64df4a0. The later cleanup call is unconditional along that continuation. The PLT jump at 0x63f0a50 binds `_Unwind_Resume`. The retained `margin_cleanup` rows are the linear suffix starting at the pad, including other pads. They are not a dynamic path trace.

## Implementation and comparison

The seven calls in the 307-byte 0x2360700 book lookup and in the 315-byte 0x5b840b0 reach the same referents in order, including the bounds failure via 0x1680cbf, sized deallocation via 0x635de30 and unwind resume. Both tables protect the bounds failure in zero-based call-site row 1. The distinct Location records name `l1/src/books.rs:14:16`. The three caller slices at 0x2bb355a, 0x547dfaa and 0x547e3ca show index lists from 0x158-byte rows and book vectors at +0x3ad8, +0x4648 and +0x3ad8, respectively.

[bookrefs.py](bookrefs.py) extracts the MIT allocator shim and iterator implementation from [lib_jem.rs](../RE-006-node115-orderbook-fde-rebuild/lib_jem.rs) at the SHA-256 pinned in the script, using a 0x120-byte opaque book. It varies the allocator's crate and LLVM tail-duplication options. It builds the rlib and a ThinLTO static archive with rustc, without Cargo or external crates. The allocator symbols are unresolved. The full STT_FUNC section must equal the symbol extent. [bookrefs.json](bookrefs.json) stores the five distinct unplaced candidate bodies, input digests and all eight attempts. Independent rebuilds reproduced these bytes. The default same-crate body was 303 bytes. Moving the allocator to the final crate produced 315. The other sizes were 306, 291 and 318. All eight miss the 307-byte extent. No alignment, masking, padding, or byte credit was applied.

## Results and limitations

- The 45 distinct starts on the issue's matching checklist before the reassignment list cover 284,973 non-overlapping FDE bytes. At the pinned commit, [registry.log](registry.log) shows zero windows beginning at these starts. Of six additional helpers checked, only 0x5b840b0 has a registry row and it carries the rust-alloc dependency tag. This selection excludes the reassignment leads and supplies no whole-component denominator.
- The three paired comparisons have 4,245/4,420 raw-equal positions. The remaining 175 differences are confined to the named operands. This is a comparison between existing #115 code copies. No reconstructed maker window is established. The larger maker and 0x22efec0 are not aligned with the smaller copies.
- Eight in-memory corruption checks reject wrong layout, callee, RIP target, conditional branch, margin mask, landing pad at a valid instruction, landing pad inside an instruction and cached import. The valid-instruction substitution passes a boundary-only check and fails full call-site comparison. No ELF or code file is modified.
- Selected caller bodies are decoded linearly. Reachability, nonlocal incoming edges, callee implementation identity, type identity, imported implementations, LSDA actions beyond the call-site table and runtime unwinding remain open. No behavior or identity gate changes. Next compare the two candidate cleanup helpers 0x5b118c0 and 0x23007c0 against independent Rust across all owned fields and both stack layouts.
