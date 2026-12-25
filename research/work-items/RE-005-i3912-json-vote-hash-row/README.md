# RE-005 #3912 · Which vote consumes the 32-byte JSON row?

Action-wire, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 20fb72a422 plus the vote-register and outcome-readers packets. Static analysis. Coordinates are ELF virtual addresses.

## Evidence

On the JSON object path 0x4730610 calls 0x3f7d580 at 0x47306f8.
The latter calls the tag decoder 0x468f3a0 with output at rsp+24.
For length one the decoder indexes the signed relative table at 0x7d52c4
by byte minus 65, checking the unsigned result against 57. Byte 0x72
takes slot 49 to 0x468f8d2. The successful result stores 16 at +1 and
zero at +0. The caller loads that second byte at 0x3f7d64c and writes
it to the result at 0x3f7d6aa after the colon check. The immediate 0x72
at 0x473070d compares the decoded discriminant, not the input character.
The path through 0x473078c indexes a second table at 0x7d9b20.

| Input | Index | Arm | Map reader | Rows visitor | Element seed | Width |
|---|---:|---|---|---|---|---:|
| r | 16 | 0x4730ed7 | 0x3c98ef0 | 0x3792a90 | 0x3f4eca0 | 32 |
| s | 17 | 0x47313f5 | 0x3cac810 | 0x3774c40 | 0x3f65bc0 | 20 |

The two seeds set different width words at 0x3f4edd5 and 0x3f65cfa
before calling 0x3fd1e90. Both subsequently call 0x3fd2570. These
widths, the source's adjacent tag declarations and the call graph
support VoteGlobalAction::R_ carrying L1Map<Hash, bool> and the
neighbor carrying L1Map<Address, bool>. They do not uniquely recover
the Rust types. offline.log records the two table words per route,
instruction bytes, E8 sites, full FDE and LSDA coordinates and hashes.

## Implementation and comparison

Use src/node115-alt-trading-action-deserialize, especially vote_global.rs,
types.rs and decode.rs. The vote-register build pins dependencies and
compilation options. build.sh adds users.rs to a scratch library to
retain another user of Vec<(Hash, bool)>. With no additional users the
visitor is 482 bytes and calls the same seed via field +153. With the
extra users its length is 486 and the relocation is at +154. The body
at 0x3792a90..0x3792c76 agrees on 458 bytes raw and all 454 fixed bytes,
including a checked duplicate-key literal reference. It already has a
comparison under alt-trading-json-3792a90. No second credit.

The only new window is 0x3f4eca0..0x3f4f0aa. The two builds agree on
the whole unplaced seed. Against the target 923 of 1034 bytes agree
raw and all 918 fixed bytes agree. The only masked fields are the
29 four-byte PC32, PLT32 and GOTPCREL operands in the compiled object.
check.py verifies the field boundaries in both disassemblies and
rejects a changed opcode and an omitted relocation on both functions.
The seed's CIE, CFI and LSDA agree. The visitor has four additional
trailing DW_CFA_nop bytes in its object. comparison.json retains both
unwind records and maps the unplaced bodies in bodies.bin.

## Placement from the adjacent reader

The same two builds also reproduce the s seed at 0x3f65bc0..0x3f65f95
(873/981 raw and 869/869 fixed). Its existing foundation comparison
alt-trading-json-3f65bc0 receives no new credit. peer.py uses the s
reader alone to determine the destinations of 26 of the 29 r fields.
It groups references by relocation kind and full compiled symbol,
including instantiation hashes, or by exact file, line and column.
It rejects inconsistent destinations for repeated symbols. Both r
invalid_length calls use the single binding observed in s. The two
result drops share a compiled symbol even though the input widths
differ. The mangled name alone cannot establish a field type.

Applying these 26 displacements to the object leaves 1,022/1,022 bytes
equal outside three vtable fields. Both tables have zero drop and size,
alignment one and a relocated pointer to 0x38db600. Using the s address
0x647c2d0 gives five unequal bytes across the three fields.

The formatter and table layout occur together 589 times. Take the
maximal contiguous run of 32-byte copies containing the s table. There
are 191 from 0x647b830 to 0x647cff0 inclusive. Exclude the entire r
FDE, then search .text for seven-byte RIP-relative LEAs with REX.W
or REX.WR. Check each hit into this run at an instruction boundary by
disassembling from the enclosing FDE start. [peer.log](peer.log) lists
190 distinct FDEs, each referencing a different single table in the run.
Omitting s too leaves two choices. Including s leaves just 0x647c350.

This assumes r uses a distinct table in the same run and that the
specified LEAs identify its peers. Other instruction forms and indirect
references are outside this search. The choice is retrospective and
conditional on this layout. Applying it at +784, +855 and +882 gives
1,034/1,034 equal bytes. Each single-bit control at the start of a
placed field fails equality. Only the unplaced object is registered.

## Results and limitations

Ten of eleven seed helper destinations, including the expected formatter
at 0x38db600 via 0x647c350+24, qualify outside their own relocations.
peek_error at 0x3ef1a90 has 102 bytes versus 207 rebuilt. Locations
and GOT destinations are checked, with allocator, panic, unwind,
transitive calls and data, enclosing map and enum identity still open.
Only the seed receives vendored-crate comparison credit in action-wire.
No gates changed. The separate foundation-small-map-json-wave4 comparison at 0x3c98ef0 uses layout stand-ins. Next test that extent with the typed row.

## Reproduce

From the repository root on Linux x86-64 use rustc 1.95.0, Python 3.12.3
with assertions enabled, Capstone 5.0.7 and pyelftools 0.33. Build the
locked dependencies once in a fresh directory. The two independent
library and harness builds use 16 codegen units, opt-level 3, overflow
checks and ThinLTO. No captured or compiled binary is run. Use --write
on the first --build to regenerate the two archives.

```sh
p=research/work-items/RE-005-i3912-json-vote-hash-row
v=research/work-items/RE-005-i3912-json-vote-register
bash "$v/deps.sh" work/base145
for d in work/row145a work/row145b; do
    bash "$p/build.sh" "$d" work/base145
    python3 -B "$p/check.py" --build "$d" >"$d.check"
    cmp "$d.check" "$p/offline.log"
    python3 -B "$p/peer.py" "$d" >"$d.peer"
    cmp "$d.peer" "$p/peer.log"
done
python3 -B "$p/check.py" >work/row145.check
cmp work/row145.check "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py" --register
python3 -B tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```
