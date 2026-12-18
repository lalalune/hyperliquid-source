# RE-001 #3929 • hybrid map debug formatting in the unowned residual

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c7571fdad1. Snapshot-3 residual, empty neighbour column.
Foundation allocation for the eight direct Debug bodies. The four &M
instances carry rust-core dependency tags because their outer symbol is
the blanket reference implementation. All 12 comparisons are partial.

## Evidence

Half-open ELF VAs. Xrefs are RIP-relative address loads, direct calls or
R_X86_64_RELATIVE slots (0x64331b8 and 0x642fd70). The methods are the
target relocations at +24 of each paired table. See comparison.json for
instruction bytes, symbols, FDE records, tables and every displacement.

| Start | End | Example xref | Probe type | Key method | Value method |
| --- | --- | --- | --- | --- | --- |
| 0x2d48240 | 0x2d48447 | 0x241f175 | `&M<Account, StateA>` | 0x24a64c0 | 0x241f4f0 |
| 0x2d488f0 | 0x2d48af7 | 0x64331b8 | `&M<Validator, Round>` | 0x292c660 | 0x2d487c0 |
| 0x2d48f30 | 0x2d49137 | 0x25ffea7 | `&M<Ip, Status>` | 0x26a0fe0 | 0x2c7c740 |
| 0x2d49da0 | 0x2d49fa7 | 0x241e5d5 | `&M<Account, StateB>` | 0x24a64c0 | 0x241f5f0 |
| 0x2e35db0 | 0x2e35fb7 | 0x241e5a0 | `M<Id, OrderA>` | 0x241ec10 | 0x25eae10 |
| 0x2e35fc0 | 0x2e361c7 | 0x2a8d5ef | `M<Client, OrderId>` | 0x26a0640 | 0x241e670 |
| 0x2e361d0 | 0x2e363d7 | 0x2e12caa | `M<Validator, M<Validator, Round>>` | 0x292c660 | 0x2d488f0 |
| 0x2e363e0 | 0x2e365e7 | 0x241f140 | `M<Id, OrderB>` | 0x241ec10 | 0x25eb0d0 |
| 0x2e365f0 | 0x2e367f7 | 0x2b4764c | `M<OrderId, Client>` | 0x241e670 | 0x26a0640 |
| 0x2e36960 | 0x2e36b67 | 0x642fd70 | `M<Priority, Id>` | 0x241ff40 | 0x241ec10 |
| 0x2e36b70 | 0x2e36d77 | 0x2a8d480 | `M<OrderId, OrderKey>` | 0x241e670 | 0x241f9e0 |
| 0x2e36d80 | 0x2e36f87 | 0x2a8d683 | `M<User, Tracker>` | 0x24a77e0 | 0x27725c0 |

The four &M functions first load the map pointer from the argument. The
other eight take it directly. All open a map with a single brace, test
the capacity niche and walk either two wrapped spans or a B-tree iterator.
On passing the first span end they move the second span into place. Each
pair goes to the registered DebugMap::entry via 0x64e1ec0 → 0x167e3c0.
The finish path checks the error and partial-entry flags, writes the
closing brace or calls panic_fmt via 0x64df6b8 → 0x1680e80. The tagged
length 0x5d corresponds to 46 literal bytes at 0x46e84f. The Location
at 0x6407830 resolves to core/src/fmt/builders.rs line 1201 column 13.

## Inference

This matches the storage and iteration model of src/node115-base/src/l1_map.rs.
mapfmt.rs independently implements a map formatter over that representation.
The formatter emits entries for both representations and hides the storage
variant. This finding concerns the selected instances only. Names are
layout stand-ins informed by registered Debug methods and the crossed-book
callers in RE-006-i3915-crossed-book-format. For example 0x241e5a0 and
0x241e5d5 reference OrderA and StateB maps from one caller. The nested
Validator map uses the reference formatter at 0x2d488f0 as its value
method. Exact user types and the semantics of the field methods are open.

## Reproduce

Repository root, Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2),
pyelftools 0.33, GNU c++filt 2.42. Static only. The ThinLTO probe is linked
for data inspection and never run. No captured program runs.

```sh
P=research/work-items/RE-001-node115-residual-map-debug
python3 "$P/check.py"
# To regenerate
python3 "$P/check.py" --register
git add "$P/README.md"
make catalogue
make verify catalogue-check
```

## Implementation and comparison

check.py records the rustc invocation. It compiles twice under work/ and
requires identical selected bytes, symbols, relocation descriptions and
referenced literal/Location values. The import limit 40 and inline hints
are probe choices. A preliminary single-pair build at the default ThinLTO
limit inlined more of DebugMap and gave 1,151 bytes instead of 519.
The retained object bytes in bodies.bin are unlinked. Only the nine ELF
relocations per function (six PC32, two GOTPCREL and one PLT32, each
four bytes with addend -4) are masked. Every target destination is checked.
The PC32 checks include the brace literals, panic message, Location and
two 32-byte vtables with no drop, size/alignment 8 and a Debug method.
Distinct K and V types must preserve the one-to-one table assignment
across the packet. Method targets are checked as actual FDE starts.
The tree calls resolve to registered Iter::next starts. The checker rejects
a shortened target, one-bit opcode corruption and separate mutations of
all nine displacements per function.

## Results and limitations

12 distinct STT_FUNC instances, 12 complete FDEs, 6,228 bytes. All 5,796
non-relocation bytes agree. All 432 relocation bytes differ. No raw-equal
function. Equal instruction sequences with different field tables use
different compiled symbols and distinct offsets in bodies.bin. No method
or data bytes are counted separately. Table shape and method assignment
do not prove equivalence of the stand-in Debug method bodies. The
write_str dispatch, transitive helpers, CFI and final link remain open.
No gate change. Next check the larger-stride 535-byte reference formatters
against their book-specific layouts and methods.

## Four order-book map reference formatters

Reference checkout 52e95ee4ad. The same #115 digest, command sequence,
compiler flags and controls above apply. These four no-file rows of
RE-006-i3915-orderbook-ownership-inventory occur as open method slots in
RE-006-i3915-orderbook-data-inventory/slots.tsv. Each incoming R_X86_64_RELATIVE
at the fourth word follows an unrelocated (0, 8, 8) header. Each body
loads the map through a reference. Compiling the Debug implementation
for &M produces the four matching core blanket-impl symbols. These are
rust-core dependencies under the foundation allocation. The two field
methods per row, not the caller allocation, connect them to the book.

| VA range | Incoming slot | Row stride | Key method | Value method | Iter::next |
| --- | --- | ---: | --- | --- | --- |
| 0x2d48000–0x2d48217 | 0x642d8f0 | 136 | 0x241e7a0 | 0x241f210 | 0x2389af0 |
| 0x2d494a0–0x2d496b7 | 0x642d8d0 | 136 | 0x241e7a0 | 0x241fb10 | 0x2389af0 |
| 0x2d496c0–0x2d498d7 | 0x642fe30 | 224 | 0x241ed40 | 0x241f7d0 | 0x2389d20 |
| 0x2d49b80–0x2d49d97 | 0x642fe50 | 224 | 0x241ed40 | 0x241fd30 | 0x2389d20 |

In the ring path each value begins eight bytes after its key. The
registered LevelKey and Oid methods and the strides suggest an eight-byte
key and 128- or 216-byte value. LevelA/B and OrderRowA/B are independent
layout representatives. Market identities and exact types remain open.
The two Oid value targets have unmatched candidates in the registry.
The pairs share instruction bytes in the unlinked object. They have
different symbols and value method relocations. A swapped value table
must fail even with identical unlinked text.

The four additional bodies contribute 1,997/2,140 raw-equal bytes and
1,996/1,996 outside the 36 relocation fields. The expanded build changes
some anonymous object symbol labels. All twelve earlier body hashes
remain the same. The packet now measures 16/16 relocation-qualified FDEs
(7,793/8,368 raw bytes equal, 7,792/7,792 outside relocations, zero whole
raw matches). No gate change. Next resolve the 216-byte value methods
at 0x241f7d0 and 0x241fd30 before claiming the full formatting path.

### Iterator comparison

The formatter build emits shorter Iter::next bodies (488 and 505 bytes
against 548 and 537). As a separate control the checker compiles the
same source with two codegen units and the default ThinLTO import limit.
One representative symbol per layout survives in this build, LevelA
and OrderRowA respectively. Both match the complete helper extents
outside four relocation fields each. The two PC32 destinations are
0x642fbc0 and 0x642e318. Their Location records match the compiler's
95-byte alloc path ending in collections/btree/navigate.rs, line 534
column 47 and line 161 column 36. Reversing the two fails. Both GOT
references resolve to the unwrap_failed slot at 0x64df830. These helpers
are already registered under rust-alloc. No helper credit here, and no
claim that a single build reproduces the full chain.
