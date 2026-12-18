# RE-005 #3912 · Exception paths of 104 Action decoder functions

Component action-wire, Linux x86-64 hl-node #115. The SHA-256 of
artifacts/node/115/hl-node is
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The reference checkout for the builds is 0a32c1f46deee64a483044d72a969b273d2a27b6
with the [decoder evidence](../RE-005-action-decoder-links-186c130/).
All addresses are ELF VAs. All offsets below are decimal bytes.
Only the existing Rust harness was built. No captured binary ran.

## Evidence

All placements here are diagnostic predictions using the #115 ELF.
The [compiler comparison](../RE-005-i3912-action-compiler-windows/)
keeps the untouched Rust output and original relocation masks for
credit. This packet changes no registry entries or gates.

Can the independently compiled definitions reproduce the exception paths
of every first-party subject in that packet, including the twelve with
no new text placement? Yes, conditional on linker addresses. Each of
104 distinct target extents has at least one exact record. The extents
cover 44,654 text bytes. The frames total 6,660 bytes and the 47 LSDAs
total 1,668 bytes, excluding alignment after the tables. There are 57
plain zR records and 47 zPLR records. The latter all use CIE 0x103d604,
whose personality reference selects slot 0x64efa28, with RELATIVE
addend 0x5cad7b0. The tool identifies that destination as rust_eh_personality.

| Function and range | FDE | LSDA | Observed transfer |
| --- | --- | --- | --- |
| VoteGlobalAction drop 0x18a3bd0–0x18a3edb | 0x1092784 | 0x1a9808 | The call at +474 goes to 0x18962d0. The five-byte protected range has landing pad +750. The cleanup call at +760 goes to 0x18952d0 and has pad +773 and action 1. |
| SetBole visitor 0x186c130–0x186c989 | 0x10895a0 | 0x1a630c | Calls at +412 and +559 share pad +2097. The call at +618 falls between covered ranges. |
| [Abstraction](../RE-005-action-json-tags-2416260/) 0x2416260–0x241652e | 0x1108a74 | 0x2199b0 | The +699 call to 0x2437610 lies in [696,704) with pad +712 and action 1. |

[comparison.json](comparison.json) preserves all target records, object
indices, raw frames, signed action filters, ranges and call offsets.
The 251 LSDA ranges contain 306 calls with explicit zero pad, 165 with
a cleanup pad and 23 with action 1 (filter -1). Use the byte immediately
before the return address for lookup. Capstone verifies the range
boundaries and the 98 distinct landing pads within their respective
compiled functions. Eleven calls have no covering range. Seven indirect
calls select 0x64df4a0 (compiled _rjem_sdallocx) and four select
0x64df4c0 (compiled panic_in_cleanup). The dynamic addends are
0x635de30 and 0x1680cab respectively. These symbol associations are
inferences. The gaps are preserved separately from explicit zero pads.

## Implementation and comparison

Use the [RE-010 Rust harness](../RE-010-alt-action-deserializers/harness/)
with its locked dependencies. Select object functions by Rust symbol
without the hash suffix, full unlinked code, relocation list and
referents, before looking at unwind. Replay the code comparison with
the original RE-010 masks. Follow each object's .rela.eh_frame to its
function and LSDA, and verify the DW.ref relocation to the personality.
Check target extents from .eh_frame. Place the backwards CIE distance,
signed PC-relative start, LSDA and personality-slot references using
the target layout. Compare the complete FDE and CIE with no padding
mask. The LSDA comparison includes the full parsed bytes with no type
relocations. The 661 controls change addresses, range, CFA instruction,
CIE version, personality slot or exception table and must fail equality.

[objects.json](objects.json) retains 796 compiled alternatives. 794
match after placement. At 0x18a6ff0–0x18a70bd two alternatives (24 and
16 units) have 68-byte frames versus 64 bytes. Only the length and
four extra trailing DW_CFA_nop bytes differ after placement. Other
objects for that same function match exactly. There are 100 distinct
unlinked code hashes. The four pairs at 0x1d95240/0x1d9c140,
0x21d4680/0x21d4c70, 0x21d4830/0x21d4b00 and 0x24a5c50/0x25e1cf0
have different linked hashes and are listed under repeated_bodies.
No new text windows or gate credit. Definition counts include repeated
instantiations. The comparison does not identify unique original Rust
types, prove global linker order or validate runtime unwinding.
Next resolve the two nested cleanup destinations of VoteGlobalAction
against the Rust definitions and their own exception tables.

## Reproduce

Run at repository root on Linux x86-64. [offline.log](offline.log)
contains pinned tool versions, hashes, two object passes and tests.
The first pass reuses the retained decoder builds. The second uses
fresh directories. Intermediate object files alone suffice for replay.
The Rust build uses opt-level 3, overflow checks, ThinLTO, save-temps
and x86_64-unknown-linux-gnu through the decoder extractor.

```sh
d=research/work-items/RE-005-action-decoder-unwind-18a3bd0
p=research/work-items/RE-005-action-decoder-links-186c130
for dir in work/dec13 work/fresh14; do
  CARGO_BUILD_JOBS=4 python3 -B "$p/extract.py" --build "$dir"/{24,16,5,4,3}
  python3 -B "$d/unwind.py" --objects "$dir"/{24,16,5,4,3}
done
python3 -B "$d/unwind.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_alt_action_deserializers_115.py
make verify catalogue-check
```
