# RE-010 #3919 | What is shared by record tags 5, 6 and 8?

Exchange allocation, rust-core dependency. Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 405a0a38a41865d857838abb9fb6807c25e2fec4. MIT compile-only
probe. All addresses are ELF VAs and all ends exclusive. No gate claim.

## Evidence

The [record dispatcher](../RE-010-i3919-exchange-record-drop/README.md)
at 0x22feb40 uses a signed displacement table at 0x5e9d2c.
Index 3 for tag 5 selects 0x22febe0. It checks the length at +24,
calls 0x23023a0 on each element starting at the pointer at +16,
advances by 0x288 at 0x22febf8 and scales capacity by 0x288.
Indices 4 and 6 select 0x22feb7b, which advances the record
pointer by 8 and tails to that same destructor at 0x22feb90.
Index 7 enters at 0x22feb7f without advancing. Tag 7 uses a
different destructor. The .text E8/E9 scan found 29 candidates,
including 0x2be9883 inside 0x2bdf8f0. census.json preserves their
enclosing FDEs and context. Only the dispatcher paths above are
interpreted. No exhaustive indirect caller claim.

0x23023a0..0x230244f has four possible deallocations. The first
two tests recur at an offset of 296 bytes.

| Capacity | Pointer | Skip condition |
| --- | --- | --- |
| +192 | +200 | zero or 0x8000000000000000 |
| +96 | +104 | dword +56 equals 2 or signed capacity is nonpositive |
| +488 | +496 | zero or 0x8000000000000000 |
| +392 | +400 | dword +352 equals 2 or signed capacity is nonpositive |

NEG followed by JO and JAE handles the first pair of exclusions.
The third capacity gets explicit sentinel and zero comparisons.
The two nested paths use JLE. Every surviving capacity is shifted
left five and passed with flags zero through 0x64df4a0. The final
transfer is a tail jump. The slot resolves to 0x635de30.

## Implementation and comparison

The Rust layout models 56 opaque bytes and two 296-byte halves.
The optional vector in each half is released before its tagged slot.
The slot uses a signed capacity and a pointer to 32-byte, trivially
droppable rows. The probe assumes valid, uniquely owned allocations
and no unwind from deallocation. The nominal types, names, live
lengths and unused bytes are unknown. No live entry is constructed.

Two clean builds agree. The complete STT_FUNC has 159/175 raw
bytes equal and 159/159 outside four GOTPCREL fields at offsets
39, 80, 116 and 163. Each has width 4, addend -4 and the same
allocator symbol. Binding the observed slot gives 175/175. One
equal-length FDE matches outside these fields. The 24-byte CIE
and 52-byte FDE agree after placing the CIE back-reference and
function PC32. Neither side has LSDA. The checker rejects one
bit change per byte, shorter and longer extents and changes to
every symbol and addend. A 16-byte row build changes only four
shift immediates at +34, +75, +111 and +151, from 5 to 4.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3,
pyelftools 0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2).
census.py uses cargo +1.95.0 rustc -j 4 --release --locked --offline
-p exch --lib with -Csave-temps, opt-level 3, ThinLTO, 16 CGUs,
overflow checks and RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all".
No captured executable or generated library is run.

    p=research/work-items/RE-010-i3919-exchange-entry-drop
    python3 "$p/census.py" >work/entry-drop.log
    cmp "$p/offline.log" work/entry-drop.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x23023a0 --stop-address=0x230244f artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x22feb40 --stop-address=0x22feead artifacts/node/115/hl-node

No vtable operands appear in this body. Allocator implementation,
surrounding record types and dispatcher identity remain open.
Next compare the whole record drop and its other vector loop.
