# RE-005 #3929 · Following both peer maps into their actual readers and sorts

Serialization, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e2148750b6 with the [peer tree](../RE-005-node115-serialization-peer-tree/)
packet. Static Rust comparison only. No new registrations, ownership
changes or gate request. The question is whether each map's own compiler
objects reproduce the functions reached by its code and data references.

## Observations

The response calls at ELF VAs 0x2e467ea and 0x5aac901 reach 0x2dd2980
and 0x4de6210. The previous 19-function comparison left a 461-byte
callback, a 484-byte vector reader and 287-byte sort wrappers. This
build rechecks the 19 and follows the symbol at each call or address
load into 21 additional FDEs. The two graphs each have 25 target VAs
and share ten. A four-unit sort probe extends that union of 40 by four
disjoint extents. Across all 44 there are 27 compiler body hashes,
six raw-equal bodies and 38 equal outside relocations.
[records.json](records.json) stores the indexed FDE, start, size,
unwind bytes, hashes, incoming build identities, instructions at fields
and destinations. [bodies.bin](bodies.bin) holds the unchanged sections
once per target followed by the negative control. Offsets are in bytes.

| Path inferred from compiler symbols | Lower | Upper |
| --- | --- | --- |
| Callback address at map +17 | 0x26e5710 | 0x5aaa460 |
| Vector call field at map +27 | 0x232cd90 | 0x58251a0 |
| Callback u32 field +22 | 0x2cd79c0 | 0x5821150 |
| Callback usize field +304 | 0x2cd7bb0 | 0x5821340 |
| Length u64 field +29 | 0x2cd7ac0 | 0x5821250 |
| Reserve to finish_grow | 0x231dc90 | 0x5963650 |

Both vector readers use slot 0x64e5008 for 0x59621c0, which calls
0x5963650. The lower reserve takes a different path. Both map roots
use slot 0x64e8678 for 0x4f3a610, whose +162 call field reaches
0x4f99e70. Both tree constructors use 0x64e52d8 for 0x4f3ac90, whose
+162 field reaches 0x4fa4110. The two 1,694-byte bodies each reference
memcpy twice and use four calls through different quicksort slots
0x64eb548 and 0x64eb9c0. The slots resolve to 0x4e880e0 and 0x4ec4a60.

The 16-unit types library produces 1,352-byte quicksort bodies and
225-byte pivot helpers. Recompiling that library with four units puts
quicksort and median3_rec together. Both drift sections retain their
symbols, code, relocation records and linked frame programs. Starting
there, the checker follows both sort cycles. The 1,336-byte quicksort
bodies call 0x5403600 at field +58 and 0x4e62c00 at +212, recurse
through the respective slots at +778 and return to their own drift
routines at +1246. Two 1,534-byte small-sort symbols converge at
0x5403600. The 200-byte pivot makes three direct recursive calls at
fixed fields +57, +79 and +105. The four-unit comparison ends at the
drift routines. Its 315-byte outer wrappers miss the 272-byte targets.
See also the [bounded transport analysis](../RE-012-node115-peers-response-set/long-sort/)
of the first path's tie order.

The 456-byte callbacks use distinct NodeIp strings at 0x5f430e and
0x93a9f1 and the same allowed range at 0x4553c0. In the lower copy,
0x26e5737 tests the variant for zero, 0x26e57ba checks four bytes
remain and 0x26e5831 compares the flag to one before the count call.
The vector checks multiplication by 24 at 0x232cdcd with a configured
limit. The capacity comparison at 0x232ce19 uses 43,690, the largest
number of those elements within one MiB. The refund checks for at
least 24 at 0x232cea2 before the indirect callback at 0x232cebc.

Nine four-entry jump tables are checked against the compiler's PC32
data relocations and instruction starts. The three slow readers are
0x5822490, 0x58225c0 and 0x5822710. The lower fast readers have
type-specific invalid-marker slots. The upper fast readers and all
slow readers use 0x64e7f78. All three slots lead to one 14-byte
0x5822700. The compiled specializations also have identical bytes.
The exact mapping of merged symbol names to slots remains inferred.

## Rebuild and comparison

[build.py](build.py) composes the MIT wave5 tuple and capped vector
code with the cross-CGU packet's variable-width integer readers.
The two types live in separate modules. [roots.rs](roots.rs) retains
slow paths in the fork library. An extra push consumer retains growth
in the types library. Without it the growth call is direct and the
vector measures 577 instead of 578 bytes. Both builds keep the earlier
tree consumer. Only the upper one retains split_off. The allocator is
tikv-jemallocator 0.6.0 from the frozen peer-entry harness lock.
These are sufficient build choices. Original module names, type
identity, compiler partitioning and source arrangement remain unknown.

21,484 of 22,470 code bytes agree raw. All 21,406 outside 266 zero
four-byte PC32, PLT32 or GOTPCREL fields with addend −4 agree.
The 25 extents beyond the earlier 19 give 12,855/13,313 raw and
12,813/12,813 outside 125 fields. The verifier follows object symbols and checks
signed displacements and dynamic slots against the observed graph.
There is no prediction of final link addresses. The two vector panic
Locations have the same target path z_forks/bincode-fork/src/de/decoder.rs
at 93/13. The build has fork.rs at 168/13. This data difference remains.

**Unwind exception.** Across the unannotated probes 43 extents pass the frame
checks, including 1,881 linked CFA bytes and 385 exception-table bytes.
The upper vector's exception table has an extra leading no-handler row
covering the first 292 bytes. The complete default record is rejected.
As a separate compiler experiment, build.py marks the cold integer
helpers with rustc_nounwind using the internal rustc_attrs feature
scoped to bincode_fork. This produces the target's 21-byte table
and matching 63-byte CFA program without changing any of the 25
upper code sections or other recorded fields. The compiler warns
about the internal feature. This tests a compiler assumption about
unwinding. It gives no proof that the node used that annotation or
that arbitrary readers cannot unwind. Never use this probe as a
runtime decoder. The unannotated upper unwind match stays open.

## Replay

From the repository root on Linux x86-64 with the locked crates cached,
Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0. Edition 2021, v0 symbols,
opt-level 3, overflow checks, ThinLTO and 16 units for types and caller
except the four-unit types build described above.
The script compiles each variant twice against one offline allocator
build. Neither probe nor target is run. Initial capture used --write.

    p=research/work-items/RE-005-node115-serialization-peer-chain
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 -B "$p/chain.py" >work/peer-chain.log
    cmp "$p/offline.log" work/peer-chain.log

[offline.log](offline.log) reports start, length, raw equal, fixed bytes
and field count. Controls cover one bit per code byte, truncation, frame
corruptions, 144 jump-table edits and swaps of six identical-source
pairs' field lists. The frame checks use the conditional upper vector
record only after requiring rejection of the default. The next targets
are a single partition reproducing both wrappers and quicksort, the
allocator and panic bodies, and an unannotated exception table match.
Integrated placement, whole-program behavior and identity remain open.
