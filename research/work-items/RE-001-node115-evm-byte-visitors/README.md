# RE-001 #3929 · EVM byte-sequence errors

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference ba7c4626f7. EVM allocation, vendored-crates dependency.
Static evidence for three empty-attribution S3 rows. No gate change.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and rustc 1.95.0 (59807616e).

```sh
p=research/work-items/RE-001-node115-evm-byte-visitors
mkdir -p work
python3 -B "$p/census.py" > work/evm-byte-visitors.log
diff -u "$p/offline.log" work/evm-byte-visitors.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

The replay uses the locked RE-008-alt-global-votes dependencies offline,
builds bytes 1.11.1 separately and compiles both probes and root.rs with
16 codegen units, overflow checks and ThinLTO. A no-op linker retains
the objects. No node or probe execution. census.json records the commands,
input hashes, ELF metadata, raw mismatches, destinations and tested masks.
Use --generate to refresh and --register to add the visitor windows via
register_census_delta. Regenerate the catalogue after registration.

## Observations

ELF VAs, ends exclusive. Each decoded FDE agrees with the S3 extent
and one full compiler STT_FUNC. Each shape occurs just once in the FDE scan.

| Unwind index | Visitor range | Direct caller / call | LSDA | Raw equal | Equal outside RELA |
|---|---|---|---|---|---|
|26189|0x267e7a0..0x267e936|0x1a49c60 / 0x1a4a129|0x22b23c|359/406|358/358|
|26252|0x2686b50..0x2686cf8|0x1aaa8b0 / 0x1aaad62|0x22bacc|374/424|372/372|
|26305|0x268d850..0x268dbf0|0x1ae5af0 / 0x1ae5fa2|0x22c264|863/928|860/860|

The respective capacity limits 8192, 1365 and 13107 are floor(1 MiB / stride)
for 128, 768 and 80 bytes. Null or exhausted input returns an empty vector.
Each nonempty path checks the count against u64::MAX before consuming a
byte. On overflow, 0x642e2b8 resolves through 0x4366e1 to serde_core
src/de/value.rs at line 1096, column 17. The source and target path
prefixes and lengths differ. The replay compares suffix and coordinates.

For the first two visitors the first byte is zero-extended and paired with tag 1. The
format piece at 0x44f07a contains “invalid type” and “expected”. The
Unexpected formatter comes through 0x64dfed0. Following the other
formatter through slot +24 distinguishes the three destinations.

| Vtable | Expected::fmt | String | Length | Contents |
|---|---|---|---:|---|
|0x642c558|0x22f5aa0|0x4814ec|30|struct SignedAuthorizationWire|
|0x642c498|0x22f5b40|0x458b5c|13|struct Header|
|0x6440fc8|0x29b0550|0x601edd|29|struct LogFlattenDeserializer|

The replay checks the object vtable relocations, the three 25-byte formatter
bodies except the checked PC32 displacement, and all three complete literals.
The calls at 0x267e892 and 0x2686c58 reach 0x18be120. The Header landing
pad calls 0x26b57d0, which walks rows in 0x300-byte steps and dispatches
through the callback table pointer at +64. The probe checks the same
extra_data offset at compile time.

The third visitor calls 0x2960920 at 0x268d98c. That helper loads
0x6440fc8 and calls 0x18be120 at 0x2960988. The grow slot 0x64dfa48
resolves to 0x1437200, passing alignment 8 and size 80 at 0x1437226.
On cleanup 0x268db17 invokes a callback via +32. The two row drops at
0x26aeda0 and 0x2309a30 are separate destinations for the temporary
and remaining rows. The vector drop at 0x26b3fa0 calls the latter.

## Inference and limits

The compiler symbols identify serde_core VecVisitor::visit_seq over
SeqDeserializer of copied u8s with rmp-serde 1.3.0 errors. probe.rs
adapts the MIT RE-011-alt-evm-decoders and RE-002-node115-evm-wire-encoders
layouts. Integer, address, bloom and byte fields are layout representatives.
These error paths do not establish successful wire decoding or transaction
semantics. A simplified Header with just a payload and arrays produced
453 bytes. The optional quantities and hashes in the EVM layout recover
the 424-byte extent and the error copy via two 16-byte loads.

With the default LLVM thresholds the first probe produced 606 and 698 bytes.
The comparison uses -inline-threshold=350 and -inlinecold-threshold=90
to inline the byte rejection while leaving Error::custom out of line.
The second probe in log/probe.rs adapts alloy-primitives 1.7.3
src/log/serde.rs under log/LICENSE-MIT. With -inline-threshold=290
and -inlinecold-threshold=45 the unannotated Log reader produced
781 bytes. Forcing the generic Log deserializer inline exposes the
flattened visitor call and gives 928 bytes. These are experimental
settings. The node's exact inlining settings remain unknown. Across
the two probes 27 objects reproduced identically on a second build.

Zero raw-equal roots, three relocation-qualified, zero unmatched in this
selection. bodies.bin preserves unmodified compiler sections. 1596/1758
positions agree raw and 1590/1590 outside 42 four-byte PC32, PLT32 or
GOTPCREL fields with addend -4. Every field is checked for destination.
Controls reject a bit flip at every unmasked position, redirected fields,
vtable and location pointers, truncation, LSDA damage and CFI damage.
CFI comparisons omit addresses and trailing zero padding. Anonymous
symbol hashes and LLVM promotion suffixes are omitted from edge labels.

Seven supporting comparisons receive no additional registration. Display
at 0x2d49fb0 matches 16/16 raw. Error::custom at 0x18be120 matches 138/154
raw and the Header vector drop at 0x26b57d0 matches 192/208 raw. Both
agree outside four relocation fields each. The Log byte helper at
0x2960920 matches 112/131 raw, both Log drops match 53/57 raw and the
vector drop matches 215/239 raw. All agree outside object relocations.
The repeated row drops provide no independent credit. Remaining work includes
0x5c4f380, allocator and indirect callbacks, full caller and data layouts,
linked unwind metadata and whole-ELF identity. Next compare the ordinary
sequence branches in the three callers with independent reader builds.
