# RE-004 #3908 · Asset to wire number on node #115

Can the complete encoder at 0x46aae30 preserve both round-trip comparisons
and the saturating outcome arithmetic? This packet covers assets on Linux
x86-64 at main 2014a59d0c9c9b36d5c2e21766adff8f8faa6645.
The only target is artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The technical gap remains valid. The issue linkage comes from the RE-004
queue and RE-004-i3908-assets-window-revalidation. The offline checkout
did not independently establish issue authorship or live status.
The catalogue had no encoder row and seed-candidates.json contained no
addresses. RE-004-i3908-b19-wire-asset-and-scaled-product reported
407–469 B for this unsuccessful direction and registered the opposite
direction at 0x46aac00. RE-004-spot-pair-115 still has 465/483 B at
0x46aa570. Local variants of that function failed to reproduce its guarded
load and shared SETE together, so its existing result stands.

## Replay at repository root

Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, GNU binutils 2.42,
rustc 1.95.0 (59807616e). No Cargo dependencies for the published probe.

```sh
p=research/work-items/RE-004-node115-m-assets-a
bash "$p/replay.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x46aae30 --stop-address=0x46ab03e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x22e9c96 --stop-address=0x22e9ca3 artifacts/node/115/hl-node
```

The script records with --record and otherwise compares temporary results
against the packet. Only the independent Rust tests execute. make doctor
reported no Ghidra. make verify authenticated the binary and verified
imports before the preexisting tools/elf_index.py packet digest failure
on initial main bf0aa9064. No shared files changed.

## Observations

The .text FDE at 0xef3cf4 (index 87617) spans [0x46aae30,0x46ab03e)
without LSDA. A direct call at 0x22e9c9e sets EDI to 1 and passes RBP in
RSI. Tag 1 loads word zero of a bounds-checked 32-byte row, then passes
metadata +0x48 and that word through 0x64e5a60 to 0x3c087b0. Bounds
failure uses l1/src/spot_meta.rs 590:25 and slot 0x64df620.
A returned byte below 2 admits the decimal multiply. JO at 0x46aae8d
selects all ones at 0x46ab022 before rejoining at 0x46aae93. Carry
handling clamps the side addition and the 100000000 offset addition.
Other bytes keep the input index.

Below 100000000, tag 1 adds 10000. Tag 0 retains values through 9999,
then adds 100000 with a guard at 0x46aaf18. Upper-word tests and the
tag/payload comparisons at 0x46aafb6 and 0x46aafc6 distinguish an
accepted number from 0xffffffff. The reverse partition uses 10000,
110000 and 100000000. Consequently perp 99899999 still fits but
99900000 changes class. Ordinary spot 99999 fits but 100000 changes
class. Outcome key 419496729 fits either side and 419496730 exceeds u32.

## Reconstruction and limits

wire.rs models these tags as Perp and Spot and checks the wide candidate
and its narrowed representation separately. The checked addition idiom
and lookup contract follow the project's MIT batch 19 resolve.rs and
meta.rs. Side names are inferred. The non-test side_of is an opaque
codegen boundary only. Tests substitute controlled responses. The actual
lookup, other metadata fields and error variants remain outside this body.

New result is a full 508 B Rust STT_FUNC versus the 526 B target.
comparison.json retains both byte strings, body.bin only the object
function. No relocation masking or placement. Exact runs are the row
load at target 0x46aae54 / object +0x1f (19 B), saturated adds at
0x46aae93 / +0x5b (47 B) and overflow value at 0x46ab022 / +0x1e0
(7 B). check.py checks branch boundaries, selected thresholds, three
object relocations, linked destinations and three single-bit controls.
See offline.log. The compiler saves fewer registers and schedules the
width check between comparisons. The target checks width earlier.
Full CFG, CFI, helper, panic data and whole-ELF identity remain open.
candidate.json is for extent-mismatch review only. No aligned score,
new matched bytes, registry change or gate promotion.
