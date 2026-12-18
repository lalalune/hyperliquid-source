# RE-010 #3919 | Which records do the two exchange iterators release?

Exchange allocation, rust-core dependency. Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 0c6e1315a4ef5daa1a3690e1bae905d146277a19. MIT static probe.
Addresses are ELF virtual addresses with exclusive ends. No gate change.

## Evidence

The exchange flushers use the same iterator descriptor on return and
on cleanup. RDI takes RSP+120 for spot and RSP+48 for perpetual.

| Route | Flusher | Normal and cleanup calls | Iterator | Record calls | Record FDE |
| --- | --- | --- | --- | --- | --- |
| Spot | 0x241a3c0 | 0x241af28, 0x241b038 | 0x2824790 | 0x28247d0, 0x282481f | 0x2777790..0x2777c5a |
| Perpetual | 0x2419810 | 0x241a12d, 0x241a35a | 0x2822f50 | 0x2822f90, 0x2822fdf | 0x2776340..0x277680a |

The iterators subtract the pointer at +8 from the end at +24. They shift
by three and multiply by the inverse of 89 or 87 modulo 2^64. On a valid
range these count 712 or 696 byte records. The loop increments the count
once and exits at one, skipping the first drop on an empty range. Both
pointer advances and both allocation size calculations agree with that
stride. The call at iterator +64 has landing pad +120. Cleanup advances
from the next record. The second call at +143 has pad +188, action 1.
The checker rejects swapping widths and changes to the inverse, strides,
capacity scales and direct calls. It records both complete iterator bodies.
These already registered callers receive no credit here.

Both record drops subtract 2 from the first word, substitute index 7 on
borrow and branch to +0x27c above index 7. The eight signed displacements
at 0x5f57a8 and 0x5f5788 give the following offsets from the respective
record start. The layout names are inferences from the earlier
[flush records](../RE-010-i3919-exchange-flush-records/README.md) probe.

| First word | Offset | Effect |
| --- | --- | --- |
| 0, 1, 9 | +0x161 | Release both sides at base |
| 2 | +0x43f | Return |
| 3 | +0x209 | Drop node via 0x277fc00, then optional rows |
| 4 | +0xe3 | Release byte buffers |
| 5 | +0x11a | Drop entries via 0x23023a0 or 0x23007c0, then free vector storage |
| 6, 8 | +0x3b | Release both sides shifted by eight bytes |
| 7 | +0x262 | Tail jump to 0x27815f0 on record +8 |
| Above 9 | +0x27c | Map or deque cleanup |

These are branch destinations. They do not establish validity for every
input word. The tag 5 vector contains 648 or 632 byte entries. At +0x11a
the length is tested before loading the pointer. At +0x151 the pointer
is loaded again on the nonzero-capacity path. The deque arm also reloads
capacity at +0x360 after the loop. The two covered node calls have landing
pads at +1199 and +1189 respectively, selecting the trailing buffer for
cleanup via 0x2783a50 before resuming the exception.

## Implementation and comparison

census.py copies the pinned MIT flush-records probe into a temporary
directory for each build. It selects extra_case and DELTA 0 or 8.
With no other changes the object reproduces the earlier 1197-byte
0x242b530 or 0x2429fd0 comparison, including relocation symbols. Those
bodies retain loop values across calls. Adding a zero-sized PhantomPinned
to Whole removes the Unpin guarantee on the enum and reproduces both
reloads, retaining the size assertions. This is a code generation control.
The binary does not establish an original marker field or a pinning API.

| Selected address | Raw | Outside fields | Placed | Placed CIE / FDE / LSDA |
| --- | --- | --- | --- | --- |
| 0x2777790 | 1154/1226 | 1146/1146 | 1226/1226 | 32 / 136 / 28 |
| 0x2776340 | 1154/1226 | 1146/1146 | 1226/1226 | 32 / 136 / 28 |

Two clean builds agree per width. bodies.bin holds complete STT_FUNC
bytes. census.json retains raw target bytes, offsets, masks, table data,
symbol names and bindings. Each body has one PC32, eleven GOTPCREL and
eight PLT32 operands, all four bytes with addend -4. Placement uses
observed destinations and S+A-P. The table uses eight PC32 fields and
their actual compiler addends. Each code and table byte is mutated in
turn. Changed symbols, addends and code extents are rejected. Switching
widths changes 22 non-relocation bytes.

Scanning all equal-length FDEs found two more placements per width.
0x25f9520 and 0x2ddd6e0 share the spot pattern. 0x25f9050 and 0x2ddacb0
share the perpetual pattern. All four change the table, node, event and
optional-row destinations. The checker verifies those alternate bindings
and tables separately. None is counted here. See also the
[asset-side observations](../RE-004-node115-spot-removal-signal/README.md).

The marker-only control still produces a 185-byte entry and 239-byte
event. The main build keeps the inline pair unchanged and uses the
[record-pair](../RE-010-i3919-exchange-record-pair/README.md) signed
capacity guard for vector elements. It uses the
[event-append](../RE-010-i3919-exchange-event-append/README.md) explicit
destructor for the two owning event variants. Both changes leave the
parent bodies unchanged. These model distinctions describe code generation.
They do not establish separate nominal types or a particular source layout.

From those same builds the checker resolves three of the five direct
helper roles per width. It reads the complete helper symbols from the
compiler objects and checks each relocation against independently
established placements. The 175-byte entries at 0x23023a0 and 0x23007c0,
238-byte event at 0x27815f0 and 30-byte optional rows at 0x2783a50 all
place exactly. These are controls only. The checker also replays the
independent placements at all six distinct helper addresses.

### Testing the recursive and tree calls together

The 16-unit builds above leave 0x277fc00 at 196 vs 297 bytes and the
938-byte cursor at 798 raw differences. partition.py rebuilds the same
specialized probe with seven codegen units, twice per width. Each new
parent body agrees byte for byte with its respective 16-unit object.
The checker repeats the code, jump table, unwind and caller checks and
resolves the references by actual object section or symbol. The comparison
below is restricted to these bound FDEs. No additional bytes are registered.

| ELF VA | Raw | Outside fields | Placed | CIE / FDE / LSDA after placement |
| --- | --- | --- | --- | --- |
| 0x23023a0 spot or 0x23007c0 perpetual | 159 | 159/159 | 175/175 | 24 / 52 / absent |
| 0x277fc00 local node | 253 | 253/253 | 297/297 | 32 / 104 / 28 |
| 0x230af10 recursive node | 253 | 253/253 | 297/297 | 32 / 104 / 28 |
| 0x27815f0 event | 194 | 194/194 | 238/238 | 32 / 72 / 36 |
| 0x2783a50 optional rows | 26 | 26/26 | 30/30 | 24 / 20 / absent |

The parent operands at +0x244 and +0x380 point at the local Node
section. Its two PLT32 fields at +97 and +209 resolve to a distinct
nonlocal definition in another object. That definition calls itself
through both fields. Both unplaced bodies and relocation lists agree.
The target displacements select 0x230af10 in all four cases. The first
call covers +96..+101 with pad +183. The cleanup call within +197..+213
has pad +291, action 1. The panic slot 0x64df4c0 resolves to 0x1680cab.
The comparison rejects changes to each body byte, extent, relocation
symbol and addend. No recursive call was redirected to the local copy.

Four of five direct helper roles now place in each build. Two gaps remain
in the tree paths. At 0x24432e0 the first difference is still +23.
Of 798 raw differences, 770 lie outside the **object's** relocation fields.
These fields do not line up with the target throughout the body.
Event operands +186, +205 and +220 resolve to one map drop symbol.
At 0x24722c0 its 730 bytes differ at 38 positions. All 14 differences
outside six fields are confined to the order of independent moves
RDI from RBX and EAX from zero, starting at +0x43 and +0x1ac.
Placing the six map operands leaves 716/730 equal. The map's 32-byte
CIE, 108-byte FDE and 16-byte LSDA all place exactly. The cursor has
156/938 equal after placement at its own eight field positions. The
suffix starting at +0x373 agrees. Its 32-byte CIE and 20-byte LSDA
match, but the 80-byte FDE differs at +55 and +56. The DW_CFA_advance_loc2
operand is 0x35d in the probe and 0x2b6 in the target.

Both objects reference a 24-byte Location at 0x642fba8 (600,48), and
the cursor also uses 0x642fc20 (198,39). Both point to the same
95-byte navigate.rs path at 0x43a956. The checker follows each
R_X86_64_64 path relocation, compares the target RELATIVE addend
and checks all 96 stored bytes including the terminator. The unwrap
failure slot at 0x64df830 resolves to 0x1680c10.

Neither tree body is credited. partition.json retains both comparisons and
the complete bound symbols and raw records for each width.

A single matching link, runtime and allocator identity, indirect references,
whole-component denominator and full ELF identity remain open. Next
test whether the cursor's front initialization can be inlined in the same
partition as its caller while retaining both node symbols.

### Binding the iterator calls to the compiled record

The [foundation comparison](../RE-001-node115-foundation-vec-drop-variants/README.md)
established iterator widths with a generic element and left its direct
callee identity open. Here chain.py compiles std::vec::IntoIter<Guard>
for each width. guard.rs gives the complete Record one transparent owner
and one out-of-line destructor. This layout is a model. No claim is made
that the original source contained this wrapper.

At eight codegen units both iterator symbols have two PLT32 relocations
at +65 and +144 to the same global Guard destructor in another object.
The checker binds that symbol to its complete definition and requires
the node calls to land at its start. It repeats the table, parent, flusher,
helper and tree checks above. The four other operands are GOTPCREL at
+106 and +176 to the deallocator slot, PLT32 at +184 to _Unwind_Resume
at 0x63f0a50 and GOTPCREL at +190 to the panic slot. Each of the six
fields is four bytes with addend -4.

The checker follows the PLT jump at 0x63f0a50 to slot 0x64ee178,
checks its push of index 1 and branch to PLT0 at 0x63f0a30, and reads
.rela.plt entry 1. This is an R_X86_64_JUMP_SLOT for undefined function
symbol 6, _Unwind_Resume. Its version index 4 resolves through
.gnu.version_r to GCC_3.0 in libgcc_s.so.1. This binds the external
reference only. The loader and implementation are outside the comparison.

| Iterator | Record | Iterator raw | Outside fields | Placed iterator | Placed record |
| --- | --- | --- | --- | --- | --- |
| 0x2824790..0x2824852 | 0x2777790 | 170/194 | 170/170 | 194/194 | 1226/1226 |
| 0x2822f50..0x2823012 | 0x2776340 | 170/194 | 170/170 | 194/194 | 1226/1226 |

Each row uses two clean builds. Both iterator and record match the
32-byte CIE after placement and the 28-byte LSDA. In this build the
object FDEs have four extra trailing zero bytes and different length
words (88 vs 84 for the iterator and 140 vs 136 for the record).
The rest matches after placement. The earlier exact record FDE results
belong to the other partitions. Tree residuals persist.

Exporting an additional pointer to drop_in_place::<Record> in a control
build keeps the same unplaced iterator and record bytes. It introduces
a five-byte E9 jump at the actual Guard destination. The record becomes
a local definition reached through this jump. The target instead enters
the full record directly at both sites. The checker distinguishes these
bindings and records the extra jump and relocation in chain.json.
Changing any iterator byte, extent, operand symbol or addend also fails.
Only the two existing iterator FDEs are tested here. No new iterator,
helper or alternate copy is registered.

## Reproduce

From the repository root on Linux x86-64, Python 3.12.3, pyelftools 0.33,
rustc 1.95.0 (59807616e, LLVM 22.1.2). The imported builder runs
cargo +1.95.0 rustc -j 4 --quiet --release --offline --locked -p exch
--lib with -Csave-temps --cfg extra_case, 16 CGUs (seven for partition.py), ThinLTO, opt-level 3,
overflow checks and RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all".
chain.py uses the same options with -j 1 and eight CGUs.
No node or rebuilt code executes.

    p=research/work-items/RE-010-i3919-exchange-iter-records
    python3 "$p/census.py" >work/iter-records.log
    cmp "$p/offline.log" work/iter-records.log
    python3 "$p/partition.py" >work/iter-partition.log
    cmp "$p/partition.log" work/iter-partition.log
    python3 "$p/chain.py" >work/iter-chain.log
    cmp "$p/chain.log" work/iter-chain.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x2777790 --stop-address=0x2777c5a artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x2776340 --stop-address=0x277680a artifacts/node/115/hl-node
