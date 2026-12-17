# RE-006 #3915 • release the user state after cancellation

Component `orderbook`, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `32a3473a5724ae6dc0d66b5fc99a981a54ed81dc`. Static ELF VAs,
half-open ranges. Independent MIT layout probe using the allocator shim
from [book-user-sweep](../RE-006-i3915-book-user-sweep/book.rs).
The prior cancellation probes model the 88-byte value with an opaque destructor.
Which resources does the caller actually release?

## Evidence

| Direct sites in per-user cancellation | Complete .text FDE | Separate cleanup witness | Map helper | Equal before / after placement |
|---|---|---|---|---|
| 0x58f4653, 0x58f4c13 | 0x5957d20..0x5957dea | 0x58c2910 | 0x594b6e0 | 165 / 202 |
| 0x58f4383, 0x58f4943 | 0x5957df0..0x5957eba | 0x58c27a0 | 0x594b750 | 166 / 202 |

These are the occupied removal paths in [borrowed-user-cancel](../RE-006-i3915-borrowed-user-cancel/README.md)
and [book-user-cancel](../RE-006-i3915-book-user-cancel/README.md).
The verifier decodes .eh_frame and checks direct sites on instruction boundaries.
In both bodies the first call takes input +0x40. The qword at +0 controls
release of the pointer at +8 for count times 8 bytes. Negating the word at
+0x20 selects the tail jump on overflow, passing +0x28. Otherwise a destructor
takes +0x20 before the nonzero capacity releases +0x28 for capacity times 224.
The unwind path from the first call still releases the first buffer and
invokes the variant destructor at +0x20. The other cleanup releases the
224-stride allocation and resumes unwinding. See [windows.json](windows.json)
for every RELA field, raw difference (offset, object, target) and body hash.

## Reconstruction and placement

The inferred layout in [state.rs](state.rs) is a primary BTreeMap at +64,
a deque of eight-byte elements at +0 and a deque/tree enum at +32.
Declaration order governs destruction. The compiler chooses the offsets.
The 88-byte value fits the observed 112-byte outer row with a 20-byte key.
Payloads and key types are stand-ins. A Vec-backed inner row in the first
ThinLTO probe gave 605 bytes with inlined drops. A nontrivial nested owner
keeps those calls out of line. No claim about its original fields follows.

Two fresh locked Rust 1.95.0 builds give the same 202-byte STT_FUNC and
11 RELA records. Only that section is compared. The two targets reuse the
one unplaced body. The linker model computes S+A-P at PLT32 or GOTPCREL
fields with addend -4. Independent cleanup functions call the map drop at
+0x13e and the primary tree drop at +0x15d. Each map helper branches to the
secondary tree drop at +0x19 and calls the deque drop at +0x21.
Helper categories use the existing sysroot registrations. Unique RELATIVE
GOT slots resolve sdallocx and panic_in_cleanup. The dynamic JUMP_SLOT and
PLT stub resolve _Unwind_Resume. Pairing the two cleanup witnesses as above
is a tested placement hypothesis, not a recovered linker map. No operand is
read from the compared bodies for placement. Reversing the pairing fails.

Two distinct FDEs, 404/404 bytes raw equal after placement, zero masked,
zero unmatched. No extra credit for the four callers or the helpers.
Each comparison rejects a shifted base, swapped map, three byte flips
(including both boundaries), eleven operand flips, a missing relocation
and a wrong relocation kind. The tests exercise empty, single and multientry
states with the system allocator. They do not run the captured program.

## Replay

From repository root on Linux x86-64, using the versions in [offline.log](offline.log).

```sh
d=research/work-items/RE-006-i3915-user-state-drop
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml" --target-dir work/teststate
python3 "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The verifier invokes cargo rustc with the packet's release profile, ThinLTO,
256 codegen units, overflow checks, save-temps and PIE.

## Overlap and unwind comparison

Main at 4bc7c01e20 registers both extents in harness-rematch-05 as
rust-core drops with unspecified types. These comparisons corroborate
those extents and independently resolve the placement, including the
distinct map cleanup calls. No new window or additional coverage.
The local windows.json describes only this experiment. The verifier checks
both target hashes against existing registrations. Its --write option
only regenerates the local comparison artifacts.

The two fresh objects also agree on the exception data. For each State
symbol the .rela.eh_frame PC and LSDA entries identify the linked
sections in the object. The 51 bytes after each target FDE header and
augmentation agree, followed by four extra zero DW_CFA_nops in the object.
The complete 40-byte exception tables at 0x3da808 and 0x3da830 agree
without masking. Two additional controls per target flip the first CFI
byte and last LSDA byte separately. See offline.log for raw bytes.
CIE/personality placement, helper internals, concrete payloads, original
type names, data/vtable identity and whole-ELF linkage remain open.
No gate requested. Next identify the types behind the two map cleanups.
