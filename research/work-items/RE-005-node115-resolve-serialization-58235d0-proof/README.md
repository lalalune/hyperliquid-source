# RE-005 #3907 — #115 octet, flag discriminant and zero encoder

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9878560a2cbe8d5243df253037a08aae046fe9cd`. Static offline evidence.

## Registration candidate

**0x58235d0..0x5823744, 372/372 equal after ten ELF relocations**, FDE
0x137ec58. SHA-256 of the placed body and target is
`c20ee1da1bdd09ad80a622719568973f8bed4016dc688fbc80f6667641217239`.
All 92 instructions including cold and cleanup paths compare without masks.
The same build reproduces the previously compared u32 vector writer
0x5821f30..0x58220d6, 422/422 after five relocations. Count only the wrapper
as new. The pre-change catalogue and seed search found no literal 58235d0 entry.
This branch registers only that wrapper as a raw-equal first-party serialization
window. `placed.bin` and `records.json` are emitted by the validated compiler
replay, not extracted from the target. No acceptance gate changes.

## Observations

The only E8 references found across .text are 0x4e45573 and 0x4e45615.
Both decode in the disjoint 534-byte FDE at 0x4e454e0. The caller loads
r15 from [rsi], passes it in rsi with rbx as return storage and clears edx.
The callee saves the two configuration words, samples input+1 before
allocation, requests capacity three and writes input+0 unchanged. Nonzero
selects dword 1, zero selects dword 0. Each path calls the same u32 writer.
Both values take its below-251 path with length one and capacity three.
Success tag 8 permits the final zero byte, with a reserve branch if full.
The error path transfers the 24-byte payload before storing its tag and
releases the buffer. The cleanup landing pad resumes unwinding.

The verifier checks actual CIE back references, FDE start and range using
the TSV as locator, internal jumps, LSDA and wrapper CFI. It places the
object FDE against the target CIE and LSDA locations. The log includes both
unplaced compiler sections, hashes, relocation offsets, exact symbols, kinds,
addends, all call edges and transitive boundary hashes.

Body placements use independent witnesses outside both comparisons.

* 0x5823480 supplies the three allocator GOT slots and unwind PLT entry.
  RELATIVE records bind the slots and the PLT relocation names _Unwind_Resume.
* 0x581dc72 and 0x581df4f in the size writer locate the two dwords.
  The compiler constant values select their addresses.
* 0x4fb5d15 calls the u32 writer. 0x581da9a calls RawVec reserve.
  Reserve reaches 0x5963650 and the allocation error slot.

Only zero fields at actual object relocations receive S + A - P, using
the GOT slot or PLT entry where applicable. The verifier compares all bytes
and rejects changes to a caller displacement, writer call, error copy and
helper reserve call after digest validation.

## Inference and limits

The matched function implements a specialized bincode-style encode-to-Vec
for an octet, a two-way u32 discriminant and a zero octet. Header, Cell,
configuration type, eight opaque error variants and Frame are independent
layout choices. The original Rust type and symbol, the meaning of the zero,
error payload ownership and reachability of invalid bool values are unknown.
The Rust test exercises valid inputs only. The harness retains general
allocation, reserve and u32 operations through function pointers to prevent
whole-program specialization. No inline assembly or byte templates.

The earlier octet-flag probe produced 352 bytes. Replaying the whole
serialization model gave 372 with 20 differences at +0xe5..+0xf8.
Straight Result propagation stored the tag first. Explicit variant forwarding
restored the payload-first copy. A smaller compilation context gave 376 bytes
with reversed cold blocks. A capacity-only buffer helper gave four extra CFI
padding bytes. Retaining a dynamically sized slice write yielded matching
CFI too. The separately compiled reserve body remains 141 vs 142 bytes.
Allocator, growth and unwind implementations, global link layout and
whole-module identity remain outside this equality claim.

MIT adaptations use wire.rs and verify.py from
RE-005-node115-whole-serialization-proof, plus writer traits from
RE-005-i3929-serialization-encode-to-vec-and-u8x20/bincode_fork.rs.
RE-005-i3929-serialization-rebuild-octet-flag-frame supplies prior semantics.

## Evidence

Change types: non-ui

The focused build uses installed rustc 1.95.0, ThinLTO, checked overflow,
Python, Capstone and pyelftools. The fresh sandbox had no offline `cc 1.12.0`
crate cache, so build.sh compiles the established zero-dependency jemalloc ABI
shim with the observed `_rjem_malloc` call shape. A libc malloc stub is linked
only into the independent Rust test executable. The compared object and target
still match exactly; allocator implementations remain outside the claim.
Run from the repository root with the authenticated #115 artifact and decoded
FDE index (`python3 tools/fde_extents.py --release 115`). The Linux replay used
Capstone 5.0.7 and pyelftools 0.33; the retained offline.log used pyelftools
0.32. The diff commands normalize only that version token and preserve all raw
comparison lines.

```sh
p=research/work-items/RE-005-node115-resolve-serialization-58235d0-proof
bash "$p/build.sh" >work/frame-replay.log
diff -u <(sed 's/pyelftools 0\.33/pyelftools 0.32/' work/frame-replay.log) "$p/offline.log"
bash "$p/build.sh" --write >work/frame-registration.log
diff -u <(sed 's/pyelftools 0\.33/pyelftools 0.32/' work/frame-registration.log) "$p/offline.log"
python3 -m unittest -v tests.test_serialization_i3907_selector_frame_115
python3 tools/byte_window_overlaps.py
make catalogue
make doctor verify test catalogue-check
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --check "$p/wire.rs"
git diff --cached --check
```

Proof of change: zero placed differences across the entire wrapper and helper,
four binary corruptions rejected, all 512 valid input pairs tested, and focused
registry corruption controls. Runtime logs: offline.log contains the static
comparison and independent Rust test output. No captured execution, public
network, signing or keys. Component identity and the other issue #3907 gaps
remain open.
