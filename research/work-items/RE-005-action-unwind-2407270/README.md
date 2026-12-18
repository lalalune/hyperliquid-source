# RE-005 #3912 · Do the Action payload writers reproduce node #115 unwinding?

Component `action-wire`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `ac7137e7e36c2a28c2816aa10296253ba150bc97` plus the
[Action peer packet](../RE-005-action-payload-links-24064f0/README.md).
Static analysis only. No new text windows or gate change.

## Evidence

All placements here are diagnostic predictions using the #115 ELF.
The [compiler comparison](../RE-005-i3912-action-compiler-windows/)
keeps the untouched Rust output and original relocation masks for
credit. This packet changes no registry entries or gates.

Among 75 literal-backed Action writers at 0x24064f0 through 0x2413d30,
67 reproduce in the peer packet's two configurations. These cover 36,001
bytes of distinct text including 17 peer witnesses. The 322 matching
object instances are alternatives, counted once per target VA.
[objects.json](objects.json) preserves each Rust object basename, SHA-256,
full STT_FUNC symbol and raw CIE and FDE with section offsets.
[comparison.json](comparison.json) indexes those alternatives and gives
the raw target record, pre-placement differences, ELF VAs, exclusive ends
and LSDA status. The peer packet and the RE-010 serializer archive supply
text bytes, operand masks and call sites.

For example, the 666-byte writer [0x240f990,0x240fc2a) calls the field
writer at 0x2457360. Its three object instances give the same frame program.
FDE 0xd0a20c references CIE 0xca6ed8. At +4 the backward distance is
0x63338 and at +8 the positive signed displacement is 0x170577c.
Its range is 0x29a. The 1,179-byte SendAsset writer at 0x2407270 uses
FDE 0xd092a4, and SpotSend at 0x2413710 uses FDE 0xd0a918.

## Implementation and comparison

[frames.py](frames.py) binds the complete unlinked function body and full
symbol to the RE-010 Rust build. It follows R_X86_64_PC32 + 0 against the
function section from .rela.eh_frame, checks the range, resolves the CIE
back-reference and requires the same 24-byte zR CIE. All 67 have empty FDE
augmentation and no LSDA. Given measured placement, it computes the CIE
distance at +4 and pcrel start at +8. The other bytes are unchanged.
All 4,368 FDE bytes agree after placement, including CFI opcodes and padding.
No masks remain in these records. Shifting the start by one, shifting the CIE
by four, flipping the low range bit and changing the first instruction each
fail comparison for all 322 instances. The target digest, unique FDE and
text checks guard against the wrong input or wrong boundary.

## Reproduce

For clean builds use the [original RE-010 Rust inputs](../RE-005-action-payload-links-24064f0/README.md#reproduce)
from 9ec94ebe8c. The newer separate-unit harness changed the objects.
Replay the recorded comparisons in the current tree.

Run at repository root on Linux x86-64 with Python 3.12 and rustc 1.95.0.
Use two empty directories for the build commands or replay the saved records
with the last two commands. The pinned RE-010 harness and Cargo.lock use
offline locked dependencies, ThinLTO, opt-level 3, overflow checks, save-temps,
24 and 6 codegen units and four jobs. Only the authored harness is compiled.
[offline.log](offline.log) records the two independent object extractions.

```sh
p=research/work-items/RE-005-action-payload-links-24064f0
d=research/work-items/RE-005-action-unwind-2407270
for out in work/frame-first work/frame-second; do
  python3 -B "$p/links.py" --build "$out"
  python3 -B "$d/frames.py" --objects "$out/DEFAULT24" "$out/DEFAULT6"
done
python3 -B "$d/frames.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

This establishes the frame contents at known locations. It does not recover
linker ordering, .eh_frame_hdr construction, unresolved text relocations,
callee identity, vtables or the component denominator. The selected builds
miss 0x2409cc0, 0x240ba90, 0x240beb0, 0x240c570, 0x240d140, 0x240eef0,
0x2410010 and 0x2412830. Next check inline-maps for the two ForceIncreaseEpoch
writers at 0x240beb0 and 0x240c570.
