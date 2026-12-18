# RE-010 #3919 | What does question registration clean up?

Exchange allocation, rust-core drop glue. Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 8b70242328479d0e34542a870139a0927973baf0. Independently
authored MIT Rust layout probe. One relocation-qualified dependency
window. No gate requested.

## Evidence

ELF VAs, exclusive ends. At 0x2c5d14a and 0x2c5d28b the exchange
function 0x2c5d0f0 calls via slots 0x64e7df8 and 0x64e7e00.
The relative relocations give 0x3c08a60 and 0x3c07ba0. These are
also the validation and application targets of the two
[register_question instantiations](../RE-010-node115-exchange-register-question/README.md).
The application function 0x3c07ba0..0x3c07de0 copies 104 bytes,
calls the [question clone](../RE-007-node115-risk-question-add/README.md)
at 0x3c07c20, then calls 0x3ecdeb0 at 0x3c07cb0.

The result's payload at stack +0x78 is copied to the stack base.
At 0x3c07d0c the subtraction of its leading word from zero tests
signed overflow, skipping the drop only for 0x8000000000000000.
At 0x3c07d17 the nonempty path drops the displaced value. At
0x3c07dcd the unwind path drops the saved value at stack +0xe0.
Both calls reach 0x3d11a40..0x3d11b15. A .text byte scan of E8/E9
candidates finds two more calls at 0x3c06556 and 0x3c06870 in
0x3c05bf0. The checker pins the enclosing FDEs and retains byte
contexts. Indirect callers have not been enumerated.

* At +0 and +24 the destructor tests capacities, calling via
  0x64df4a0 only for nonzero values with pointers at +8 and +32.
* At 0x3d11a75 it reads the first tree at +56. A null root sets
  both endpoint tags and the length to zero. Otherwise the two
  endpoints share the same root and height. The loop at 0x3d11ad0
  calls 0x390d330 until the first return word is zero.
* The tail jump at 0x3d11af3 and cleanup call at 0x3d11b02 both
  pass the second tree at +80 to 0x392f8e0. The latter precedes
  unwind resume, with a separate panic-in-cleanup edge.

## Implementation and comparison

The Rust model uses two Strings, a word and two BTreeSets.
The distinct element types model separate monomorphizations.
Neither the nominal types nor the element semantics follow from
drop glue. Exposing a consumer of the first set's owning iterator
keeps dying_next out of line. Removing the consumer yields 105
bytes with two outlined map drops. The source does not call any
captured function.

Two clean builds agree. The complete STT_FUNC and target FDE each
span 213 bytes. Raw 185/213, outside fields 185/185, placed 213/213.
All seven object fields are four bytes with addend -4. GOTPCREL
offsets 28, 49 and 209 bind the deallocator and panic slots.
PLT32 offsets 151, 180, 195 and 203 bind dying_next, both map
drops and unwind resume. Placement uses observed destinations.
No vtable or constant pool references occur in the body. The
placed 32-byte CIE and 36-byte LSDA agree. The 64-byte object
FDE has four more trailing zeros and a different length word
than the 60-byte target FDE. No whole-ELF identity claim.

The census rejects one bit flip at each byte position, either
extent change, and a changed symbol or addend at each operand.
Five other FDEs (0x302f5e0, 0x3d94d60, 0x3ddda50, 0x3f420f0,
0x46ee8f0) match outside those fields with the same destinations.
Only the copy reached by the two application edges is proposed.

The same build emits both tree helpers. Their symbols are resolved
from the drop object's relocations. Both are already registered
elsewhere. Here dying_next is 850 bytes against 834, and the map
drop is 730 bytes on both sides with 14 differences outside the
object fields. census.json preserves both unplaced bodies, operands
and target bytes. Neither helper receives credit here. Allocator,
unwind runtime, full registration callers and data identity remain
open. Next resolve the 104-byte move into the inline event path
at 0x2c5d291 and its second use after reserve.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, pyelftools 0.33,
rustc 1.95.0 (59807616e, LLVM 22.1.2). The adjacent event-append
checker runs locked offline release builds with ThinLTO, 16 CGUs,
opt-level 3, overflow checks, save-temps and unresolved allocator
symbols for static object inspection. No captured execution.

    p=research/work-items/RE-010-i3919-exchange-question-drop
    python3 "$p/census.py" >work/question-drop.log
    cmp "$p/offline.log" work/question-drop.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x3d11a40 --stop-address=0x3d11b15 artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x3c07ba0 --stop-address=0x3c07de0 artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x2c5d0f0 --stop-address=0x2c5d4ae artifacts/node/115/hl-node
