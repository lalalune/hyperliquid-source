# RE-001 #3906 · MultiSigTracker JSON sequence visitor

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static reconstruction of [0x281a470,0x281a7b6), FDE 0x114c508.
This closes the 575 vs 838 byte sequence-arm mismatch recorded in
RE-001-foundation-state-maps-2d7ac80.

## Observations

The checker re-reads these calls and descriptor loads from the ELF.
The MultiSigTracker parent at 0x1e58fa0 loads user_to_multi_sig_signers
and calls 0x2d7ac80 at 0x1e59217 and 0x1e5931b. The dispatcher calls
0x281a470 at 0x2d7ad71. The sequence reader calls 0x1dca800 at
0x281a52a. That helper calls 0x1ee08e0 at 0x1dcaab6. The latter
loads authorizedUsers, threshold and the two-element MultiSigSigners
descriptor. The visitor references duplicate key at 0x5f7454 and
calls 0x2da74d0 at 0x281a6db.

The full compiled function matches 776/838 raw bytes and 774/774
outside 16 disjoint four-byte PC32, PLT32 and GOTPCREL fields with
addend -4. Every destination is decoded separately. Exchanging the
tree drain and tree drop destinations or redirecting collection to
0x3cb9cd0 survives masking but fails binding. A one-byte shift,
extension, truncation and a low-bit flip at every offset all fail.

## Inferences and controls

The independent model adapts the MIT deployer-sets packet's JSON
consumers, the state-maps Key model and the locked L1Map library.
Keeping both StrRead entry paths and both consuming set directions
with six ThinLTO units gets the nested drain inlined. The model uses
a 20-byte key and a set of such keys with a machine-word threshold.
The struct field names follow the ELF descriptors. No wire format,
threshold width or original type identity follows from this alone.

| Array width | Visitor bytes | Visitor qualifies | Set dying_next bytes equal outside fields at 0x2447f90 |
|---|---|---|---|
| 19 | 838 | yes | 713/906 |
| 20 | 838 | yes | 906/906 |
| 21 | 838 | yes | 713/906 |
| 25 | 870 | no | 683/906 |

The nested set drain distinguishes the widths even where the visitor
cannot. Its 938 bytes, the 139-byte drop at 0x246e3a0 and 352-byte
vector drop at 0x2775a10 qualify after field exclusion. Only the
visitor is registered. The element reader is 962 vs 1117, collection
866 vs 738 and custom error construction 110 vs 123. Next isolate
the element reader. Nested bindings, data, vtables and whole-ELF
identity remain open. No helper, twin or gate credit.

## Unwind and reproduction

The initial equal-length unwind check failed. The object FDE has
88 bytes and the linked FDE 84. offline.log and census.json preserve
both. Compare CFI from offset 21 through 83 exactly and require four
additional zero DW_CFA_nop bytes in the object. Check the length words
separately. Exclude the CIE delta, initial PC and LSDA pointer. The
32-byte CIE matches outside the personality relocation. Check the
personality slot and all 60 LSDA bytes independently. This does not
establish complete unwind identity.

Use two empty directories on Linux x86-64 with rustc 1.95.0 (59807616e,
LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and
binutils 2.42. Locked offline stream builds can be reused by appending
--reuse to each build command. The executable crate uses opt-level 3,
overflow checks, v0 mangling and six ThinLTO units. No code executes
from the target. bodies.bin contains the compiler output. The checker
requires the same bytes, digests, fields and control results twice.

```sh
p=research/work-items/RE-001-foundation-members-seq-281a470
bash "$p/build.sh" work/members20a
bash "$p/build.sh" work/members20b
python3 -B "$p/check.py" work/members20a work/members20b >work/members20.log
cmp "$p/offline.log" work/members20.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

Initial generation uses --write on check.py and --register on census.py.
