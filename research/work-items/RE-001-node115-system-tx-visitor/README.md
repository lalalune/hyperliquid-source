# RE-001 #3929 · Archive system transaction byte visitor

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e28adc31db. Storage allocation, dependency vendored-crates.
Which archive field uses the 288-byte elements at 0x267fd40?

## Evidence

All addresses are ELF VAs. S3 row 26199 has empty attribution.
The sole direct transfer to the 649-byte FDE 0x267fd40..0x267ffc9
is the call at 0x196d7b2. Its caller 0x196d300 is reached from
0x1968f20 at 0x1969813 and 0x196ae60. The archive reader references
system_txs at 0x196b99a (0x5ca767). The parallel array path at
0x196d4b7 calls 0x2689540, which reaches 0x1be2370 at 0x268960a.
That reader references tx at 0x1be3775 and 0x1be4413, from at
0x1be4465 and receipt at 0x1be44b4. The array path has existing
S3 attribution and receives no comparison credit here.

0x267fd68 caps initial allocation at 3640 rows (floor of 1 MiB / 288).
0x267fe4e calls 0x2d23580 with a zero-extended byte. This error
helper also matches a TransactionSignedWire candidate in
[alt-evm-decoders](../RE-011-alt-evm-decoders/README.md).
[expected.py](expected.py) disambiguates that match. The LEA at 0x2d235a4
loads 0x644faf8, whose RELATIVE slot +24 reaches 0x2d4a6f0. That
formatter passes exactly 19 bytes from 0x7c35d8, "struct SystemTxWire".
The helper's earlier type label is therefore unsuitable here. This
also corroborates the adjacent [book visitor packet](../RE-001-node115-book-entry-visitors/README.md).
Its two error tables (0x642ec98 and 0x642ed18) reach 0x24202c0
and pass the same ten bytes at 0x5ed2ac, "enum Entry". See
[expected.log](expected.log) for all three paths and nine negative controls. 0x267fe59 compares
the first 16 bytes against little-endian 5 at 0x4507f0. All lanes equal
takes the error branch. The success path copies the remaining 272 bytes
then pushes a complete 288-byte row. Growth via 0x64e6138 reaches
0x43bcfa0, which passes alignment 16 and size 288 at 0x43bcfc6.
On an error, 0x267ff35 calls 0x2327e80, the vector destructor in
[archive-cleanup](../RE-009-i3910-archive-cleanup/README.md).
It calls 0x23097b0 for the transaction and conditionally 0x2310540
for the receipt at +224. Growth unwind reaches 0x26b1f80 for the
temporary and 0x26b5ba0 for the vector.

The combined evidence supports Vec<SystemTxWire> as in
[wire.rs](../../../src/node115-db/archive-block/wire.rs).
[probe.rs](probe.rs) uses a five-variant, 224-byte transaction layout,
optional receipt and optional address. Its transaction payloads and
log representation are stand-ins. No wire compatibility claim.

## Implementation and comparison

serde_core 1.0.229 VecVisitor::visit_seq over SeqDeserializer of
copied bytes with rmp-serde 1.3.0 errors. Keeping only the system
vector at 16 codegen units yielded 723 bytes with a loop over
destructors in the error path. Retaining the receipt and transaction
vectors at four units and LLVM import limit 120 yielded the separate
cleanup call. These are probe settings. The target flags remain open.

Two builds gave identical sets of four probe objects. One complete
STT_FUNC and FDE, zero raw-equal, one relocation-qualified, zero
unmatched. [bodies.bin](bodies.bin) preserves the compiler output.
584/649 raw bytes equal and 581/581 equal outside 17 four-byte
PC32, GOTPCREL and PLT32 object relocations with addend −4.
[census.json](census.json) records raw mismatches, all destinations
and one matching FDE shape. The tag constant matches in full.
Overflow Location at 0x642e2b8 agrees on src/de/value.rs line 1096
column 17. Build prefixes and lengths differ. The anonymous Location
symbol hash varies by build path and is omitted. LSDA at 0x22b3c0
matches bytewise. CFI agrees after trailing DW_CFA_nop padding.
Controls reject opcode, truncation, each redirected operand, changed
LSDA and changed CFI. Complete helper and vtable comparisons, CIE/personality
linkage and complete storage identity remain open. Next compare the inner
transaction decoder at the ordinary array reader. No gate change.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and
rustc 1.95.0 (LLVM 22.1.2). The script builds the locked global-votes
dependencies offline, compiles vendored bytes 1.11.1 from source and
emits ThinLTO objects with a no-op linker. Commands and hashes are in
census.json. No probe or captured executable runs. See [offline.log](offline.log).

```sh
p=research/work-items/RE-001-node115-system-tx-visitor
python3 -B "$p/census.py"
python3 -B "$p/expected.py" | diff -u "$p/expected.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x267fd40 --stop-address=0x267ffc9 artifacts/node/115/hl-node
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use --generate to refresh the comparison and --register for the existing
dep-vendored-crates-05 shard through register_census_delta. Regenerate
the catalogue after registration.
