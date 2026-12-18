# RE-002 #3929 · Which trie producers populate the retained proof event?

RR04 whole-ELF integration. Foundation allocation, vendored-crates dependency.
Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 2b229abcff. Static ELF virtual addresses with exclusive
ends. No execution of the node, visor or probe. No gate change.

## Evidence

The [tracing paths](../RE-002-i3929-elf-tracing-paths/) reached four
registration calls. All four enclosing FDEs now match the same
alloy-trie 0.9.5 ProofRetainer::retain_unchecked symbol outside the
compiler's 19 relocation fields. These are the only four such matches
among all 825-byte FDEs. Each has its own code and local data addresses.
The single 771-byte match is hashbrown HashMap::insert reached from all
four +128 fields. [records.json](records.json) records each source
relocation and linked target operand. [bodies.bin](bodies.bin) holds the
two unlinked symbols once each.

| FDE range | Raw equal | Hex encoder | String Value table | Location |
|---|---:|---|---|---|
| 0x1433770..0x1433aa9 | 752/825 | 0x143ad90 | 0x63f4d78 | 0x63f4d20 |
| 0x1447e00..0x1448139 | 753/825 | 0x144caa0 | 0x63f5ac0 | 0x63f5a68 |
| 0x4315280..0x43155b9 | 750/825 | 0x4592620 | 0x64857e0 | 0x64857c8 |
| 0x5bd5680..0x5bd59b9 | 764/825 | 0x5bd4bb0 | 0x64beae8 | 0x64bea90 |
| 0x1454470..0x1454773 | 749/771 | | | |

Five dependency comparisons, 3,768/4,071 raw bytes, 3,743/3,743 outside
82 four-byte PC32, PLT32 or GOTPCREL fields. No complete raw-equal
function. The SHUFPD memory operand at insert +573 has addend -5
because the immediate follows it. The other fields use -4. The insert
loads bcmp via GLOB_DAT 0x64df9f8 and calls through R8. Its hash_one at
0x1455440 and reserve_rehash via 0x64dfc10 to 0x14536c0 also match
outside compiler fields. The latter is 1,664 bytes in this build.
No additional helper credit. Parsed CIE, personality, call frame program
and LSDA agree for all five, with four extra trailing DW_CFA_nop bytes
in the compiler FDE against 0x4315280. There are six call-site records
per producer and five for insert.

At +181 and +700 the same GOT slot 0x64df988 selects DefaultCallsite
0x64efa30. Its metadata pointer selects 0x63f6150 whose +64 points back.
The compiled 24-byte callsite, 120-byte metadata, 48-byte name list
and 48-byte callsite vtable reproduce this layout. The names are
message, path, proof. The +479, +520 and +556 fields supply three
Value tables for Arguments, DebugValue and String. The last four
32-byte tables above carry two RELATIVE relocations each, for drop
and record. They are zero-compared in the [data audit](../RE-002-node115-data-objects/).
All twelve tables agree in storage, relocation offsets and immediate
method bodies outside compiler fields. String drops select 0x1434b10,
0x14491a0, 0x4355970 and 0x5bd6e60. String record is shared at 0x5d000b0.
The deeper Debug callbacks and the callsite vtable methods remain
separate comparisons. Prior tracing and [mask](../RE-002-i3929-elf-trie-masks/)
findings overlap this path.

Scanning .text E8/E9 displacements and decoding from the enclosing
FDE starts gives 24 incoming direct edges. Eighteen agree at the
compiler's relocation offsets in matching root, leaf, branch and
extension callers. For 0x4315280, five come from 0x430d990 and one
from 0x430d830. Those two callers remain unmatched. Indirect calls
and code outside FDEs are outside this scan.

## Location evidence

[locations.log](locations.log) compares all 187 zero-compared
alloy-trie panic Locations from the audit. The .text scan considers
terminal RIP disp32 LEAs decoded from FDE starts. It finds 208 uses.
For each use the log gives object, RELATIVE addend, path suffix,
raw storage, function bounds and FDE, instruction and operand offset,
then the source symbol, size, hash and PC32 field. All 187 records
(4,488 bytes of storage) match compiler records including exact path
bytes at the relocated pointer, length, line and column. Only 33
records (792 bytes) are also paired at equal operand offsets in
25 aligned functions. The other 154 are data-only matches. This
includes the leaf payload length at 0x64857b0 referenced by
0x4313d81, which needed the separate unoptimized leaf probe.
The four producer Locations above are included once. No additional
.rodata claim or change to the baseline audit.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, Capstone 5.0.7, NumPy 2.3.5.
The MIT probe takes a function address to retain dependency code.
The [census harness](../RE-002-i3929-alloy-trie-census/harness/)
supplies the manifest and starting lock. The script uses cached
crates, verifies both resulting lock hashes and builds offline with
ThinLTO, opt-level 3 and overflow checks. It remaps only the
alloy-trie source directory to the path recorded by the artifact.
The separate leaf probe emits an object at opt-level 0.

~~~sh
set -eu
p=research/work-items/RE-002-i3929-elf-retained-proof
bash "$p/build.sh" work/i24ctrl control
for d in work/i24runA work/i24runB; do
  bash "$p/build.sh" "$d"
  python3 -B "$p/check.py" --check "$d" work/i24ctrl >"$d.report"
  python3 -B "$p/locations.py" "$d" >"$d.locations"
  cmp "$p/offline.log" "$d.report"
  cmp "$p/locations.log" "$d.locations"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
~~~

Generation uses --record then --register via upsert_windows in
dep-vendored-crates-06. Two builds gave identical reports and bodies.
Controls include truncation, opcode damage, changing each operand's
destination, shifting the data and path addresses, and flipping the
source line. With const-hex 1.14.0 and bytes 1.12.2 the producer
measures 822 bytes. Bytes 1.11.1 reproduces the target's address
passing at both indirect drops. These versions are compatible inputs,
not a unique source lock.

The four encode_inner bodies agree outside compiler fields. The
0x5bd4bb0 LSDA differs and its SSSE3 callee 0x5bd6e90 differs in code.
The tracing enablement helper measures 409 versus 413 bytes and
get_default at 0x5d004c0 has seven non-field differences. See
[offline.log](offline.log) for the helper and unwind gaps. The next
question is which build context reproduces the 25,942-byte update
with five inlined retention edges.
