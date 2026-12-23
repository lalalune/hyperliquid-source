# RE-005 #3912 · JSON fields for Modify and EvmRawTx

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Build reference ea9be65410, registration base 2911f2cf6a. Which ID forms
reach the two JSON map entries, and how does the compact byte-string field
differ? Static analysis only. All addresses are ELF VAs with exclusive ends.

## Evidence

The [offline replay](offline.log) walks the three caller FDEs from their
starts. It checks each key address, length and direct call and repeats
the caller comparisons from the registry. Each callee covers a full
.text FDE and a complete Rust STT_FUNC in the corresponding probe build.

| Caller and call | Literal | Callee | Raw bytes equal | Outside relocation fields |
|---|---|---|---:|---:|
| Modify 0x51a5790 at 0x51a580d | oid at 0x91e438 | 0x506f7b0..0x506f9cc | 499/540 | 492/492 |
| Modify 0x51a5bb0 at 0x51a5c33 | oid at 0x91e438 | 0x508e2c0..0x508e3fb | 284/315 | 279/279 |
| EvmRawTx 0x4f08430 at 0x4f0849e | data at 0x45a158 | 0x506e0a0..0x506e228 | 362/392 | 356/356 |

The two Modify entries add 855 dependency bytes under action-wire,
783 raw and 771 outside 21 relocation fields. No whole raw match.
While this was in progress 2eb80429e5 registered 0x506e0a0 using
the EVM extraData entry at 0x507a4c0. We retain that registration and
replay it alongside this independent action caller and type projection.
The third row adds no coverage.

### Observations

* At 0x506f859 the compact writer tests byte zero against 1. On that
  branch it advances the pointer by one, clears 34 bytes on the stack
  and calls 0x4e1c250 with lengths 34 and 16. The other branch loads a
  qword at +8 and calls 0x54282a0. It compares output length to unused
  capacity, reserves on overflow of available space and skips memcpy at
  length zero. Both paths join at +0x124. The numeric path clears eax
  first. The hex path carries the writer's return through the epilogue.
* The pretty writer calls 0x510d230, writes 3a 20 and tests byte zero
  against 0 at +0x4c. Its two paths call 0x54282a0 and 0x4e1c140.
  A nonzero hex result skips the success store to formatter byte +32.
  Both hex callees compare to 260-byte serialize_raw specializations.
  The decimal callee compares to the 322-byte itoa u64 writer.
* The compact data writer passes the qwords at +8 and +16 together
  with the serializer to 0x50b46e0 at +0xb1 and clears eax on return.
  The observed layout supports a slice projection. Ownership and the
  remaining words are unknown.

### Inference and limits

[probe.rs](probe.rs) uses an untagged enum of numeric Oid and a
16-byte Cloid. Only tags 0 and 1 are modeled. The opposite comparisons
in the two copies cannot establish behavior on an invalid enum.
The Data projection uses the existing prefixed hexadecimal implementation
on the infallible in-memory path. A local formatter uses the default
compact methods, so the escape call stays direct. The scratch serde_json
uses the borrowed-vector writer from RE-005-compact-operation-50c5a90.
Two separate inlining settings model the observed key boundaries. The
original compiler partition and graph remain unknown.

[census.json](census.json) gives hashes, raw differences, destinations
and the exact four-byte PC32, PLT32 and GOTPCREL masks from the objects.
[bodies.bin](bodies.bin) contains the unlinked Rust text. Each field has
addend -4. The replay resolves the panic and memcpy slots, checks the
40-byte panic text and checks ser.rs line and column (641 or 664, column
42). Build path prefixes differ. The compact escape call passes through
a five-byte jump in the probe. Its destination matches 0x50a3510 outside
relocations. The probe's write_data helper differs at 227 versus 235 bytes.
The 235-byte registration at 0x50b46e0 independently rechecks. All other
local immediate function comparisons qualify outside relocation fields.
No vtable operand was observed. CFI rows match and neither side has an
LSDA in the three entries. Transitive destinations, full unwind sections,
memcpy implementation and linked placement remain open.

Changing only key inlining produces 295, 782 and 135 bytes respectively.
The 20-byte control uses a 42-byte buffer and yields 538 bytes for compact
oid while data stays unchanged. The comparator also rejects both one-byte
length changes and one bit flipped at each position, including masked
bytes via destination checks. No first-party, helper, twin or gate credit.
Next compare the compact grouping switch reached at 0x5933da9.

After 84bae5372e the registry uses placed operands for the copies at
0x506e0a0 and 0x50b46e0. The replay checks those records and separately
compares the original compiler output from 0x507a4c0 and 0x25ce7e0
against both FDEs in each pair using the original relocation records.
The independent witness hashes in the log identify the unplaced bytes.

## Reproduce

From the repository root on Linux x86-64 using rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7, pyelftools 0.33
and binutils 2.42. [build.sh](build.sh) uses the RE-010-alt-action-serializers
harness lock f544f36cb371c342d7497e5b2fc60853ed57ab357efdc737bf1ca45dafdffd87,
thin LTO, checked overflow, opt-level 3, four driver codegen units and
saved objects. Only scratch copies change. Use fresh paths.

```bash
p=research/work-items/RE-005-json-fields-506f7b0
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
for m in compact pretty; do
    for r in a b; do bash "$p/build.sh" work/json81$m$r "$m"; done
done
bash "$p/build.sh" work/json81widea wide
python3 -B "$p/census.py" work/json81{compacta,compactb,prettya,prettyb,widea} >work/replay81.log
diff -u "$p/offline.log" work/replay81.log
python3 -B tools/byte_window_overlaps.py
```

Use --write to regenerate the comparison and --register to route the
registrar's two new rows to fp-action-wire. Follow with make catalogue
and make verify catalogue-check. No captured program or probe is executed.
