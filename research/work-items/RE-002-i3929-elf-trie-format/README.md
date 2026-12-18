# RE-002 #3929 · Where do the trie path formatters read their templates?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
RR04, foundation allocation, vendored-crates and rust-core dependencies.
Reference checkout 11be8a56c3. Static ELF VAs, ends exclusive. No gate change.

## Evidence

The [mask packet](../RE-002-i3929-elf-trie-masks/) reached four unmatched
Debug callbacks behind tracing Value tables. Its alloy-trie build with
ruint 1.21.1 emitted an 8-byte reference forwarder. A separate build
retaining the two reference depths with nybbles 0.4.8 and ruint 1.20.0
inlines the shift and hex formatting setup. Three of the four callbacks
now agree outside address operands. The two builds also differ in which
functions are live. This comparison does not isolate the crate version
as the sole cause or recover the original dependency lock.

| Empty text VA | Direct | One reference | Two references | LowerHex |
|---|---|---|---|---|
| 0x458ae8 | 0x1425780 | | | 0x1439870 |
| 0x458bfa | | 0x1435800 | 0x1435940 | 0x1439870 |
| 0x45a438 | 0x1447430 | | | 0x144a7c0 |
| 0x45a51d | | 0x144d140 | 0x144d280 | 0x144a7c0 |
| 0x45af34 | | 0x14550d0 | 0x1455210 | 0x14542c0 |
| 0x7cb3a7 | 0x43c5a00 | 0x43507a0 unequal | 0x4350cb0 unequal | 0x43be570 |
| 0x940a31 | 0x5bcc570 | | | 0x5bd39f0 |
| 0x940da0 | | 0x5bd6b90 | 0x5bd6cd0 | 0x5bd39f0 |

Each pair starts with the eleven bytes of `Nibbles(0x)` used on the
empty branch. At +11 a separate 21-byte compiled format object starts
with a length byte and ten literal bytes. Its last ten bytes are
`d3 20 00 00 69 01 00 01 29 00`. The [data audit](../RE-002-node115-data-objects/)
has zero bytes compared in all 24 rows and calls those tails binary data
behind text. The PC32 operands select both exact objects in each row of
the table. The 256 bytes include two pairs also addressed by the earlier
[direct](../RE-001-node115-nybbles-debug/) and
[reference](../RE-001-node115-nybbles-ref-debug/) comparisons. The
verifier scans the complete file for the concatenated pair and finds no
further copies. It does not exclude isolated copies of either part.

The `tables` build creates two Debug trait objects. Their +24
R_X86_64_64 relocations name the same unplaced bodies emitted by the
individual probes. Nine RELATIVE method slots lead to the eight matched
reference FDEs. Both 0x63f60d0 and 0x63f6558 lead to 0x14550d0, counted
once. Three prior chains through 0x63f5268, 0x63f5ca0 and 0x64be808 now
reach matched two-reference code. See [offline.log](offline.log) for
all nine addresses. No runtime invocation is inferred.

## Implementation and comparison

Each specialization matches four complete FDEs in the search over all
equal extents. Direct and two-reference bodies are both 322 bytes.
Their prefixes and PC32 positions differ. The one-reference body is
319 bytes. The matched symbols have equal parsed unwind records. All
four signed displacements per body have width four and addend -4.
They select a 428-byte LowerHex, both literal addresses and the GOT
slot 0x64df6f0 whose RELATIVE addend is 0x1680500. Every selected
LowerHex body agrees outside its own eight fields. Its placement is
covered separately by [the hex packet](../RE-002-node115-ruint-hex-link/).
The records preserve all unplaced Debug operands, target bytes of each
field, hashes and destinations. The 963 bytes in bodies.bin are the
three complete compiler sections in direct, one, two order.

Of twelve matches the last three addresses in the two 0x94 rows are
already registered. Only nine new extents enter the dependency shards,
three for nybbles and six for core reference Debug. Zero are raw-equal
as whole bodies. 2,760/2,889 bytes match raw, 2,745/2,745 match outside
36 fields. Controls reject a shifted literal pair, truncation, a flipped
opcode and each changed displacement. No first-party credit.

Two complete negatives remain at 325 and 328 bytes. Each is six bytes
longer than the corresponding reference symbol. Their RIP targets
agree with the direct body's four destinations. Next test why the writer
pair loads occur later in these versions. The empty-branch writer slot,
full caller coverage and final ELF placement remain open.

## Replay

Linux AMD64, rustc 1.95.0 (59807616e), Python 3.12.3, Capstone 5.0.7.
Use the existing [alloy harness](../RE-002-i3929-p01-alloy-consensus-rlp/harness/)
with lock SHA-256 80776e1a5a2d58ee93ee729c34e10140b6311c9eab5df77cbc6b945a5b70d48f.
The probe uses only its locked nybbles dependency and transitive crates.
ThinLTO, release optimization, overflow checks and saved objects. From
the repository root with locked dependencies cached, run

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-trie-format
for d in A B; do
    bash "$p/build.sh" "work/i21path$d"
    python3 -B "$p/check.py" --check "work/i21path$d" >"work/i21fmt$d.report"
    cmp "$p/offline.log" "work/i21fmt$d.report"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Generation used --record on A then --register on B before both checks.
The latter uses the existing shard-aware upsert_windows helper. No node
or probe executable runs. The twin groups measure distinct target
extents and share their corresponding compiler section.
