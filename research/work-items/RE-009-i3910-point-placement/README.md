# RE-009 · #3910 · Archive reads, writes and route releases

Linux x86-64 hl-node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the compiler supply the fields for these twelve existing Storage bodies and
their exception records while the target ranges are withheld?

Eleven complete bodies agree. Of 138 four-byte fields, 134 can be placed.
The remaining four distinguish copies of two callees in the RPC constructor.
All 12 FDEs, 11 exception tables and two dispatch tables agree without masks.
The separate data contributions below exclude prior coverage. No new code
window or whole-module completion follows.

## Code comparisons

| Start | Rust role | Bytes | Raw equal | Placed equal | Fields placed |
|---|---|---:|---:|---:|---:|
| 0x26985d0 | stored row decoder | 398 | 342 | 398 | 15/15 |
| 0x2698f40 | point reader | 394 | 353 | 394 | 11/11 |
| 0x29b0880 | task failure | 227 | 190 | 227 | 10/10 |
| 0x2a191e0 | point future poll | 967 | 857 | 967 | 28/28 |
| 0x2c7f720 | task failure twin | 227 | 190 | 227 | 10/10 |
| 0x51b2d90 | EVM database middle route release | 153 | 125 | 153 | 8/8 |
| 0x5b0a510 | blocks release | 153 | 127 | 153 | 8/8 |
| 0x5b0d4b0 | larger tree release | 153 | 127 | 153 | 8/8 |
| 0x5b27940 | larger tree release | 153 | 125 | 153 | 8/8 |
| 0x5b57740 | transaction lookup serializer | 274 | 242 | 274 | 8/8 |
| 0x5b57860 | archive forwarder | 406 | 366 | 406 | 11/11 |
| 0x5b57a00 | RPC group constructor | 326 | 280 | 310 | 9/13 |
| Total | | 3,831 | 3,324 | 3,815 | 134/138 |

[Unplaced compiler sections](objects.json) supply every instruction and
relocation. [Bindings](bindings.py) computes each signed PC32, PLT32 and
GOTPCREL value as S + A − P. Every field is initially zero. All addends are
−4 except the nested dispatch at poll+0x11c, which has +12. [Results](records.json)
give each base and the raw, placed and target hashes. The four unknown bases
are null and those fields stay zero in [placed.hex](placed.hex). Source offsets
in each file count decoded bytes. This is a placement comparison against the
known ELF layout. It does not reconstruct the original link order.

## Disjoint evidence

- The transaction and height readers at 0x2698760 and 0x2698b20 agree on
  the RocksDB pin operations, MessagePack error reporter, text formatter
  and cleanup calls. The scanner at 0x2698000 supplies the two key calls and
  the decoder reference. A unique 12,255-byte indexed visitor calls the
  independent enum reader at both +0x1d4 and +0x81d.
- [Task ownership](../RE-009-node115-archive-task-ownership/) constrains
  0x2b2be60. The task table at 0x6449510 contains its run pointer, the second
  entry point at +24 and the size and alignment tuple at +56. Only one
  747-byte spawner references that table. Only one 354-byte poll combines
  slot +24, Pending tag 4, a 992-byte copy and the memcpy GOT slot.
  The two 95-byte [nested cleanups](../RE-009-node115-archive-joins/)
  differ outside their two fields. The disjoint range poll selects the
  other one. Three sibling polls select the same two base source locations.
- The two task failure copies reuse one Rust section. Calls in 0x2a04070
  and 0x2cb1eb0 distinguish their 58-byte cold routines. Calls in 0x29e32d0
  and 0x2c881e0 distinguish the 135-byte cleanups. Each pair agrees at
  three internal references. Structurally identical drops can be assigned
  other source types, so those comparisons alone do not recover type names.
- A separate map encoder and the neighboring serializer select the MessagePack
  helpers and both field names. The forwarder's three stores each have two
  matching encoder calls and a call to the same RocksDB submission routine.
  The event release is the 555-byte candidate with the system-transaction
  cleanup call and the observed layout. [Witnesses](witnesses.json) records
  28 independent registered bodies as start, end, ID, target digest and
  evidence path. Replay checks their complete FDE extents and hashes.
  GOT bindings require a unique dynamic entry inside .got. memcpy and
  _Unwind_Resume use the dynamic symbol and PLT records.
- The [RPC construction evidence](../RE-009-node115-db-router-callers/)
  distinguishes the archive routes from the 0x1b20-byte EVM database.
  At 0x38c2690, kinds 26, 27 and 28 are constructed in that order. The
  second wrapper moves 0x908 bytes to the middle position. At 0x51c3190,
  both cleanup paths drop +0x908 through 0x51b2d90. This is consistent
  with EvmStateContracts. It shares the larger tree release with the RPC
  pair but uses 0x51c3960 for the writer. That combination also occurs at
  0x51c8060 in a different caller. No reattribution of that copy is assumed.

## Limits on the RPC constructor

The caller at 0x51cf360 constructs the blocks router at 0x57c5cf0 and
passes it to the group. Searching complete indexed functions with the same
code and destinations, changing only the tree cleanup, leaves 0x57c58d0
and 0x57c6110. Replacing the writer and tree destinations in the compiled
[route releases](../RE-009-i3910-route-release-shape/) selects one blocks
release and the unordered pair 0x5b0d4b0 and 0x5b27940. The observed order
of the two pairs follows in the table. These addresses are read after
prediction for the ambiguity test only.

| Offsets in 0x5b57a00 | Observed destinations in order | Same external references |
|---|---|---:|
| +0x27 and +0x3c | 0x57c58d0, 0x57c6110 | 37 |
| +0x118 and +0x127 | 0x5b27940, 0x5b0d4b0 | 8 |

For both pairs the two full ELF relocation symbols are identical in the
rebuilt caller. At a common base the target copies agree in instructions,
all external destinations, CFI and LSDA. Swapping the two addresses changes
only the two displacements. Sorting by kind is unreliable even for the
disjoint EVM constructor, whose router addresses sort as 27, 26, 28.
A second test hides all 326 bytes and scans every possible E8, E9 and
RIP-relative LEA in the 83,719,936-byte .text plus all .rela.dyn addends.
Neither member of either pair has a surviving reference. The survey still
finds the separate blocks call at 0x51d04e1, both 0x51b2d90 references, both
0x51c8060 references, the task-table LEA and its dynamic run pointer. This
test cannot exclude other forms of indirect call.

The +0x59 literal is a separate inference. There are exactly two copies of
`evm_block_and_receipts`. The inline path at 0x51cf360+0x1384 uses 0x91fd49.
Assigning the other pool's copy, 0x93ed59, to the out-of-line constructor
predicts the field and agrees with its compiler literal. No separate data
credit is requested for this inference.

## Additional file-backed data

| Owner | .eh_frame address and size | .gcc_except_table address and size |
|---|---|---|
| 0x26985d0 | 0x112ba40 + 68 | 0x22ca24 + 44 |
| 0x2698f40 | 0x112bb24 + 84 | 0x22caf0 + 20 |
| 0x2a191e0 | 0x116b1dc + 84 | previously covered |
| 0x2c7f720 | 0x118e4c4 + 56 | 0x270900 + 36 |
| 0x5b57740 | 0xfd37b4 + 64 | no LSDA |
| 0x5b57860 | 0x13be670 + 84 | 0x3f70e8 + 48 |
| 0x5b57a00 | 0x13be6c4 + 68 | 0x3f7118 + 48 |

[unwind.hex](unwind.hex) contains 704 bytes across 12 records, 631 equal
before placement. The .eh_frame_hdr index supplies the FDE starts. The
nearest outside FDEs agree on the CIE. Their LSDA pointers bound the packed
tables, including two adjacent forwarder and group tables. The poll instead
starts immediately after the previous typed table's negative-filter terminator
and four-byte alignment. [unwind.py](unwind.py) places the CIE distances,
code and LSDA fields. The verifier checks the resulting complete records,
the personality slot at 0x64efa28 and call-site landing instruction boundaries.

The [earlier poll](../RE-011-node115-i3922-archive-placements/) and the
[solo forwarder](../RE-009-i3910-archive-forward/) had 88-byte compiler FDEs
against 84 bytes. The 16-CGU point poll here has the required 84-byte record.
The forwarder is retained by a batch caller that takes a vector of events.
Its instruction bytes, fields, CIE and LSDA stay equal to the solo probe.
The FDE is now followed by another record and rustc emits the 84-byte version
directly. No CFI padding or lengths are edited.

[constants.hex](constants.hex) contains four more records, 66 bytes with
38 equal before placement. [constants.py](constants.py) derives the
seven-cell decoder table at 0x5f2b14 from the surrounding tables at
0x5f2af8 and 0x5f2b30. Every PC32 addend comes from the compiled .rodata
section. This supplies the missing decoder case from
[the jump-table survey](../RE-009-i3910-storage-jump-tables/).
The 16-byte task reference at 0x6445158 has a zero pointer in the file,
a length of 17 and a RELATIVE addend pointing to the 17-byte task name at
0x602780. The range poll selects that reference. The neighboring serializer
selects the five-byte `index` name at 0x93e2a0.

A complete overlap scan of 128,374 data records at
`3ec973d625a1aced38545d4d46000651ed099323` excludes the existing
0x29b0880 FDE and LSDA, the point poll's LSDA and dispatch table, and
all four route FDEs and LSDAs. Even the three trailing bytes outside each
33-byte route LSDA registration remain excluded.

## Reproduce

The build uses the existing independent probes and the pinned dependency
graphs in [rebuild.sh](rebuild.sh). Source baseline
`7f21f18d2f99514a8d8d5c84635931ecb883bada`. The working copy of the scan
manifest uses bytes 1.11.1 and the point reader patch. No tracked source
or lockfile is changed. [objects.py](objects.py) selects complete ELF
function sections, their RELA records, exception records and associated
data. Only path-sensitive Rust symbol suffixes and anonymous prefixes
are normalized in printed symbol names.

Run from the repository root with Linux x86-64 rustc 1.95.0, the locked
crates cached offline, Python 3, Capstone 5.0.7 and pyelftools 0.33.

```sh
p=research/work-items/RE-009-i3910-point-placement
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
bash "$p/rebuild.sh" work/point-placement-rebuild
```

[Build output](build.log) retains the toolchain, Cargo results and compiler
comparison. The first native compile chose the host serde build because both
builds carried the same rustflags. Selecting the fingerprint with the derive
feature and resuming at the native rustc invocations produced the same nine
compiler extracts as the independent builds. The recipe includes this fix.

[Offline output](offline.log) records the comparison. The verifier withholds
40 code, unwind and constant ranges totalling 5,193 bytes. Direct reads of
those ranges fail. The rodata pool scanner substitutes 0xcc and then zero
for every withheld range and both placements must agree. It flips a bit at
each code byte, tests shifted bindings, truncation and window shifts, and
compares changed exception bytes and table cells. Only the 16 declared
instruction bytes tolerate changes. The probes use link-only empty native
archives and unresolved symbols for the two CGU inspections. No linked
fixture or captured node is executed. Helper internals, original source
names, the complete runtime behavior and the Storage gate remain open.

### Registry masks

[remaining.json](remaining.json) contains exactly the four compiler fields
whose offsets are in the nonempty `residual` array in [records.json](records.json).
All four have a null base. They retain their original symbol, addend, type and
offset. The complete placed bytes for this body start at 3,505 in
[placed.hex](placed.hex), with offsets counted after decoding.

[task-relocation.json](task-relocation.json) records the 8-byte
R_X86_64_RELATIVE field at offset zero in the 16-byte task reference.
Its addend is the `relative_addend` in the matching `constants_records`
row. The registry checks the zero word and the captured dynamic relocation
separately. Only the eight length bytes are comparable outside the field.
