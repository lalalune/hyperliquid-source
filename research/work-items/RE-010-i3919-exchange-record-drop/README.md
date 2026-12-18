# RE-010 #3919 | Which destructor does tag 7 select?

Exchange allocation, shared rust-core dependency. Node #115 Linux
x86-64, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 405a0a38a41865d857838abb9fb6807c25e2fec4. All addresses
are ELF VAs, ends exclusive. MIT static probe. No gate requested.

## Evidence

In question registration 0x2c5d0f0, the success branch writes 7
at the head of a 712-byte record at 0x2c5d3d7. The unwind edge
calls vector drop 0x2c8a810 at 0x2c5d495. Its element calls at
0x2c8a840 and 0x2c8a8a0 lead to 0x22feb40. The initial reservation
has zero live records. This edge identifies the record type without
implying that the empty vector actually drops a record.

Both 0x22feb40 and 0x22fcdc0 subtract 2 from the first word, select
index 7 on borrow, and branch away for an unsigned index above 7.
The remaining indices use signed dword displacements relative to
the table base. For tag 7, index 5 selects these two paths.

| Record drop | Table | Case | Tail jump after adding 8 to the record address |
| --- | --- | --- | --- |
| 0x22feb40 | 0x5e9d2c | 0x22feb95 | 0x22febaa to 0x230e2d0 |
| 0x22fcdc0 | 0x5e9d0c | 0x22fce15 | 0x22fce2a to 0x230e2d0 |

Both adjacent tags 6 and 8 instead share another case. A complete
.text scan for E8/E9 candidates reaching 0x230e2d0 also finds
0x230831a, 0x230833d and 0x2308358 inside 0x2308300. That iterator
drop is reached from 0x233ca4a inside the
[orderbook extend](../RE-006-node115-event-chain-extend/README.md).
The evidence identifies a shared destructor. Indirect uses are open.

At 0x230e2d0 a sign mask and biased first word select cases zero,
two and the no-cleanup exit. With first word 0x8000000000000001
the result is two. This arm checks capacities at +8 and +32,
drops a tree at +64 and tail-calls the same tree helper at +88.
The unwind path also drops the second tree. The nonnegative first
word case checks capacities at +0, +32, +64 and +88.

## Implementation and comparison

The original [event-append](../RE-010-i3919-exchange-event-append/README.md)
negative control replaces manually guarded fields with owned fields
and uses compiler-generated drop glue. Its original comparison still
fails at 0x24388c0 (239 vs 238 bytes). The array guard and record
drop have different destinations. The event shape models the two
tree payloads as BTreeSets. The nominal key types and other event
variants are unresolved.

The checker rebuilds the automatic control twice from that MIT
source. Both objects must also agree with the archived original
control, including all symbol names and operands. The full STT_FUNC
is compared with 0x230e2d0..0x230e3bf. All eleven fields are four
bytes with addend -4. GOTPCREL offsets 62, 83, 128, 149, 170, 198
and 235 bind allocator and cleanup panic slots. PLT32 offsets
92, 111, 221 and 229 bind tree drop 0x24722c0 and unwind resume.
Placement uses observed destinations. The checker rejects a bit
change at each byte, either extent change, and a wrong symbol or
addend in each field. census.json preserves the table entries,
call contexts, metrics, unwind bytes and twin destinations.

198/239 bytes agree raw and 195/195 outside the eleven fields.
All 239 agree after placement. The placed 32-byte CIE, 72-byte
FDE and 32-byte LSDA agree. The comparison tests the selected
FDE, then scans all equal-length FDEs separately. At 0x4e517c0
and 0x5955290 the bytes outside the fields also match but all three
tree calls go to 0x5242f10. Neither copy is claimed.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc 1.95.0
(59807616e, LLVM 22.1.2). Run from the repository root.
The adjacent event-append build runs cargo +1.95.0 rustc -j 4
--quiet --release --offline --locked -p exch --lib with -Csave-temps,
16 CGUs, opt-level 3, ThinLTO, overflow checks and
RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all".
All analysis is static.

    p=research/work-items/RE-010-i3919-exchange-record-drop
    python3 "$p/census.py" >work/record-drop.log
    cmp "$p/offline.log" work/record-drop.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x22feb40 --stop-address=0x22feead artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x230e2d0 --stop-address=0x230e3bf artifacts/node/115/hl-node

The record dispatchers remain uncompiled. There are no direct
vtable references in this payload drop. Allocator, tree and runtime
identity and the full component denominator stay open. Next resolve
how the tag 5 vector loop and tags 6 and 8 share 0x23023a0.
