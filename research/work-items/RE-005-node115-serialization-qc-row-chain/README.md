# RE-005 #3929 · Following the QC row through the signature reader

Serialization, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference ba7e732ed6. Static Rust object and ELF analysis. No registration
or gate change. The question is whether the compiled row that the QC
map actually passes to its vector reader reproduces both the callback
and its next call, without losing any of the map's other matches.

## Observations

The [QC parent](../RE-005-node115-serialization-qc-outlined-votes/)
calls the map at 0x5968e97. Its 453-byte body at ELF VA 0x4de6470
loads 0x5820e50 at 0x4de647d and calls 0x5825e60 at 0x4de6489.
The [wide maps](../RE-005-node115-serialization-wide-maps/)
build matched the map with a 509-byte row. This build follows the
symbol on the map's PC32 field at +16 and observes the following
extents, checked against the target FDE and header. Ends are exclusive.

| VA range | Compiler role | Raw equal | Outside RELAs |
| --- | --- | ---: | ---: |
| 0x5820e50..0x582101f | row | 459/463 | 459/459 |
| 0x542efe0..0x542f1c2 | read_sig | 476/482 | 474/474 |

At 0x5820e53 mode one selects a charge of 20 bytes. An old count
above UINT64_MAX minus 20 fails at the overflow check. The count
store at 0x5820e70 precedes the limit comparison at 0x5820e74.
The comparison at 0x5820e7d puts 19 remaining bytes on the short
path. With at least 20, the cursor and remaining length stores at
0x5820ebc and 0x5820ec0 precede the first input load at 0x5820ec4.
The call at 0x5820efc uses the compiler's +173 field. It reaches
0x542efe0, whose calls at 0x542eff8 and 0x542f03c use +25 and +93
to reach the same 0x5821540 word reader. At 0x542f127 the last
byte is read and at 0x542f1ac it is stored at result offset 72.
This is wire decoding only. No signature validation is inferred.

## Implementation and controls

[row.rs](row.rs) adapts the earlier [address](../RE-005-node115-serialization-address20-reader/)
and [tuple](../RE-005-node115-serialization-vote-triples/) models to
a single caller. An octet representation converts to a 20-byte
ordered key. The signature wrapper consumes a triple. Retaining
the address of read_sig keeps the return register live. These
are compiler hypotheses. [read.rs](read.rs) supplies the slice
implementation for fixed reads while keeping the scalar reader's
ordinary copy order. Replacing only the fixed read call with the
ordinary read keeps the row length, symbol, signature call offset
and map body. It changes 50 fixed bytes between offsets 108 and 160.
The ordering evidence concerns the generated code. It does not
determine the spelling of the original Rust.

[qc.py](qc.py) checks the 15 QC sections against the earlier body
hashes, relocation fields and target instructions. It follows the
new compiler symbols, checks the two additional sections and
deduplicates the resulting graph by target VA. [records.json](records.json)
contains all 17 FDEs, compiler and target hashes, symbol references,
frame data, unmatched sections and the negative row. [bodies.bin](bodies.bin)
contains the unchanged sections indexed by byte offset. [offline.log](offline.log)
records 8,335/8,655 raw and 8,287/8,287 outside 92 four-byte
PC32, PLT32 and GOTPCREL fields. Each requires an unplaced zero
field with addend -4 and the specified target displacement. This
overlaps existing separate comparisons and adds no coverage credit.
The replay rejects individual byte flips, truncated bodies and frame
edits on matching records. It checks the known vector LSDA failure.

## Reproduce

From the checkout root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
GNU binutils 2.42 and rustc 1.95.0 (59807616e). Use the cached locked
peer-entry dependencies. The script builds tikv-jemallocator 0.6.0
offline and frozen with four jobs, then twice builds both variants
from fresh directories. It uses edition 2021, opt-level 3, checked
overflow, v0 symbols, ThinLTO and 16 support and caller CGUs. It
compares both captures and the recorded files. No binary is executed
from the target artifacts. Use --write only to regenerate captures.

~~~sh
p=research/work-items/RE-005-node115-serialization-qc-row-chain
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/qc.py" >work/qc-row-chain.log
cmp "$p/offline.log" work/qc-row-chain.log
objdump -d -Mintel --start-address=0x5820e50 --stop-address=0x582101f artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x542efe0 --stop-address=0x542f1c2 artifacts/node/115/hl-node
~~~

## Limitations

Sixteen frames match under the prior CIE and FDE padding rules,
including 640 CFA and 147 LSDA bytes. The 0x5825e60 code and CFA
match. Its extra five-byte LSDA entry persists. The refund location
is node.rs line 77 column 17 instead of the fork's decoder.rs line
93 column 13. Prior import and target location checks are inherited
through the pinned ELF and earlier packet. The long sorts at
0x4f39140 and 0x4f3ab90 still produce 221 bytes against 247.
The 0x5821540 section emits 338 against 479. Next test the
[RE-008 collector](../RE-008-node115-consensus-signature-limbs/)
with this exact call chain. Final placement, external bodies, full
unwind and integrated component identity remain open.
