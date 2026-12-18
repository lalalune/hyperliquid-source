# RE-001 #3929 · Which Result formatter prints the unverified rows?

Linux AMD64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 38d9142afe. Foundation allocation, rust-core dependency. ELF VAs.
Scope is four empty-attribution S3 FDEs and their reference edges.

## Evidence

| Complete .text FDE | Caller or slot | Raw | Outside RELA |
| --- | --- | --- | --- |
| 0x5a2dea0..0x5a2e0a4 | 0x5a2e825, 0x5a2e95c | 464/516 | 460/460 |
| 0x5a2e420..0x5a2e624 | RELATIVE at 0x64a1908 | 462/516 | 460/460 |
| 0x5b08a40..0x5b08af6 | 0x5a2df7f, 0x5a2e057 | 168/182 | 166/166 |
| 0x5a2d790..0x5a2d85d | RELATIVE at 0x649feb0 | 191/205 | 189/189 |

The first two read the discriminant through a reference and take the
payload address at +8. Tag 1 selects the three bytes Err at 0x93a179.
The other arm prints Ok from 0x93a177. Both have compact and indented
paths. The indented path references the same 24-byte, align-8
PadAdapter layout. At 0x64078f8 the vtable's method slots resolve to
0x1686bd0, 0x1686b70 and 0x168aa10. The checker compares the stored
table bytes and binds each method relocation separately.

The two direct calls from 0x5a2e730, previously attributed to GossipRpcResponse
in [transport wave 3](../RE-012-i3911-transport-fp-relocations-wave3/comparison.json),
select the first Result formatter. Its Err edge reaches 0x5a2d540, the
ClientBlocksError reference formatter. Both Ok edges select 0x5b08a40.
That routine reads the pointer at +8 and count at +16. It opens with
the byte at 0x46eadc, walks 16 bytes per row through slot 0x64dfa40
(0x167e150), then writes the byte at 0x46e84e on success. The two
one-byte strings are square brackets. The vtable at 0x64a1990 binds the
element to 0x5b08b00 via 0x64a19a8. This resolves the earlier
[open list-versus-map question](../RE-001-i3914-l1-shared-residual-ownership/README.md).
The [element comparison](../RE-001-i3914-l1-shared-relocations/comparison.json)
identifies a reference to Unverified. A vector of unverified rows is
the inference, with a DebugList entry call in the probe.

The second Result formatter is itself a method in the table at 0x64a18f0.
Its success edge reaches 0x5615db0, consistent with unsigned word
formatting. Failure goes through the 12-byte adapter 0x4e392f0 and slot
0x64dfc18 to 0x14566a0, previously attributed to anyhow ErrorImpl debug.
The word's domain and concrete error type remain unknown.

The formatter at 0x4f0dd90 loads ClientBlock at 0x4f0ddaf, the field
name txs at 0x4f0ddf4 and its method table 0x649fe98 at 0x4f0ddfb.
The +24 slot selects the fourth extent. This list follows an extra
indirection, skips two words and advances by 40 bytes per entry. The
table at 0x64a1910 points to 0x4d99670. [i17arc.rs](i17arc.rs) uses
an Arc of a vector of five-word stand-ins. The layout is consistent
with shared ownership. The wrapper type and the fields of an entry
remain inferences. The entry formatter is outside this comparison.

## Implementation and controls

[i17res.rs](i17res.rs) uses two standard Result instantiations, Vec and
Debug on references. Item, BlockError and Report are layout stand-ins.
The report call is opaque. The local BlockError child measures 596 bytes
against 584 and is excluded. The replay checks the existing target-side
584-byte error and 296-byte item comparisons outside 40 and 12 field
bytes respectively. The numeric adapters match outside their fields.
No extra helper credit. A 16-unit build produced 205 bytes for the vector
of 16-byte rows. Two units reproduce the first three extents together.

Both 516-byte compiler sections contain identical instructions. The
replay follows each PLT32 symbol to its own child pair and tests both
swapped assignments. Both fail. All four windows together give
1,285/1,419 raw bytes and 1,275/1,275 outside 36 four-byte fields.
[records.json](records.json) retains symbols, ELF relocation kinds,
addends, destinations, vtable bindings, full hashes and raw differences.
Only compiler PC32, PLT32 and GOTPCREL fields with addend -4 are
excluded. The checker resolves each displacement against the target,
verifies source and linked strings and checks each RELATIVE addend
used for a table or GOT binding. Low-bit mutations at every byte and
truncation fail for all four windows. No LSDA is present. CFI, the
concrete writer vtables, remaining child operands, nominal types and
whole-ELF identity remain open. No gate change.

## Reproduce

Linux x86-64 with Python 3.12, pyelftools, Capstone and rustc 1.95.0.
Both probes use ThinLTO and checked overflow. The Result probe uses
two codegen units and the txs probe uses sixteen.
The linker command is true. Neither probe nor target is run.
Initial capture used --record then --register before make catalogue.

```sh
set -eu
p=research/work-items/RE-001-node115-result-debug-lists
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/result-debug-a work/result-debug-b; do
    python3 -B "$p/replay.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
objdump -d -Mintel --start-address=0x5b08a40 --stop-address=0x5b08af6 artifacts/node/115/hl-node
```

Next follow the users of the table at 0x64a18f0 to constrain the
unsigned result's type.
