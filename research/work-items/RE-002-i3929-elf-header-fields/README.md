# RE-002 #3929 · Which Header arrays feed the two JSON sequence visitors?

RR04 ELF integration, foundation allocation, vendored-crates dependency.
Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0c6e1315a4. All addresses are ELF virtual addresses with exclusive
ends. Static analysis only. No gate change.

## Evidence

The [Serde census](../RE-001-node115-serde-name-arrays/unmodelled.tsv)
records a 25-name sequence twice. The [object audit](../RE-002-node115-data-objects/)
records two 400-byte arrays with zero bytes compared. The new probe
instantiates JSON decoding of `Vec<alloy_consensus::Header>`. Its
library visitor references a six-byte type name and a single 400-byte
array in another codegen unit. The latter has exactly 25 R_X86_64_64
relocations at multiples of 16. Each has addend zero. The checker reads
the referenced symbol at its actual section offset, including symbols
that start inside a merged string section.

| Visitor FDE | Header name | Array | Lookahead | Struct decoder | Vector drop |
|---|---|---|---|---|---|
| 0x268b200..0x268b46b | 0x5eaa4e | 0x642ced8 | 0x1dbe700 | 0x1e7a3e0 | 0x26b57d0 |
| 0x38a2da0..0x38a300b | 0x7ca625 | 0x64867a0 | 0x3f4cb30 | 0x4056950 | 0x38fdd80 |

Both visitors set ECX to 6 and R9D to 25. The LEAs at +0xc1 and
+0xc8 load RDX and R8. The call at +0xcf consumes the two slices.
The success path copies a 0x300-byte element into the vector. The
cleanup path passes the address at +0x58 through the +0x20 indirect
method. The grow call selects GOT slot 0x64e6170 in both copies.

The complete unlinked array bytes equal both on-disk arrays. Half
of those bytes are zero pointer storage. Checking all 50 RELATIVE
addends independently yields exactly the 25 compiled names in order.
The two copies share only `transactionsRoot` at 0x4557a0 and
`gasLimit` at 0x4591f0. The other 23 names have distinct placements.
The alias pairs `ommersHash` / `sha3Uncles` and `beneficiary` /
`miner` account for two extra entries beyond the 23 fields in
[Alloy Header](../../../src/node115-db/vendor/alloy-consensus-2.1.1/src/block/header.rs).
The array comparison accounts for 800 previously uncompared audit bytes.
No separate credit for string contents or duplicated compiler output.

## Implementation and comparison

The complete 619-byte library symbol selects exactly these two FDEs
among all equal lengths outside its 14 four-byte relocations. The
parsed unwind records agree. Raw equality is 564 and 566 bytes,
1,130/1,238 overall, zero entire raw matches. Non-field equality is
1,126/1,126. Each body has seven GOTPCREL, five PLT32 and two PC32
fields with addend -4. [records.json](records.json) preserves every
target field and destination, with a shared source at offset zero in
[bodies.bin](bodies.bin). Both windows are dependency comparisons.

The symbol edges in [offline.log](offline.log) also reproduce both
303-byte lookaheads, both 208-byte vector drops and one shared 100-byte
growth routine at 0x43bc1a0 outside their compiler fields, with equal
parsed unwind records. These five existing windows receive no new
credit. The checker follows the dynamic memcpy import and the
_Unwind_Resume PLT entry and checks the allocator and panic GOT addends.
The helper log lists all further destinations without claiming
transitive closure.

Compiling the same retention function directly into a binary emits
618 bytes. Its growth call lacks the six-byte GOT form. The 20,316-byte
library struct decoder differs in extent from both target callees at
18,263 and 18,305 bytes. The comparison establishes the table consumers.
The full decoders remain open. The library and direct builds also
differ in codegen unit settings. No unique profile or original lock is
inferred. For each visitor 17 controls reject a short body, an opcode
change, each changed displacement and substitution of the other table.
For each array 53 controls reject truncation, a shifted base, swapped
equal-length names, every changed length and every pointer shifted one
byte. Next test whether retaining a second deserialization format moves
the field matcher out of line in the two decoder bodies. Indirect drop
targets and final linked identity remain open.

## Calling sequence and error vtables

A third registered dependency window at 0x1e3bdb0..0x1e3c05c is
the 684-byte serde_json deserialize_seq caller. It calls the visitor at
0x268b200 from +0xc2. Its unlinked section starts at offset 619 in
bodies.bin. It is the only equal-size FDE matching outside 24 four-byte
fields. Parsed unwind records agree. The raw result is 590/684 and
the non-field result is 588/588. Together the three distinct FDEs give
1,720/1,922 raw bytes and 1,714/1,714 outside 52 fields. Their two
compiled bodies occupy 1,303 bytes.

At +0x1b6 the LEA supplies 0x64239a0 to the invalid-type path. The
748-byte caller at 0x3fc86d0 calls 0x38a2da0 from +0xc2 and supplies
0x647e6b8 at +0x1fa. It differs in the error cleanup code and receives
no window. Both 32-byte tables match the same compiler object with
alignment one, size zero and no drop. Its sole relocation at +24 names
the Expected formatter. The two target RELATIVE addends select
0x26a13f0 and 0x38db620. Both complete 25-byte callbacks agree outside
one PC32 field with equal parsed unwind records. That field selects
the ten bytes of `a sequence` at 0x5f3f65 and 0x7a03c9 respectively.
These 64 table bytes were also uncompared in the audit, for 864 bytes
including the field arrays. The callback code is excluded from the
three-window total.

The serde_json Location suffixes match. The de.rs coordinates agree
at line 1750 column 17. The read.rs records disagree at line 597 in
the build and 570 in the target, both column 9. The paths have
different prefixes. No Location equality or exact version is claimed.
The first caller agrees with a from_str build. The visitor body alone
does not distinguish a string reader from a slice reader.

## Reproduce

From repository root on Linux AMD64, Python 3.12.3 and rustc 1.95.0
(59807616e). The existing [JSON RPC harness](../RE-011-i3922-jsonrpsee-server-glue/harness/)
pins alloy-consensus 2.1.1, serde_json 1.0.154, bytes 1.11.1 and
tikv-jemallocator 0.6.0. The build script verifies the lock digest. ThinLTO,
overflow checks and 16 library codegen units. The extra u64 sequence
keeps a second user of the JSON lookahead. No target or probe runs.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-header-fields
h=research/work-items/RE-011-i3922-jsonrpsee-server-glue/harness
cargo +1.95.0 fetch --locked --manifest-path "$h/Cargo.toml" --target x86_64-unknown-linux-gnu
for d in A B; do
    bash "$p/build.sh" "work/i22header$d"
    python3 -B "$p/check.py" --check "work/i22header$d" >"work/i22header$d.report"
    cmp "$p/offline.log" "work/i22header$d.report"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Generation uses --record on A then --register on B before the checks.
Registration uses upsert_windows for dep-vendored-crates-06.
