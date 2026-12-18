# RE-005 #3912 · Asset field calls from LiquidateAction

Action-wire dependency comparison for Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ee05bdffa8. The [parent experiment](../RE-005-i3912-liquidate-rmp/)
keeps serialize_newtype_struct out of line for Address. The same build
also outlines it for Asset. That explains the two 124-byte candidates
against 134-byte targets. This comparison uses the parent build script
with an alternate Rust patch in its disposable source tree.

## Results

Use [Plain<u32>](plain.patch) for the isolated variant only, with a
matching field type in the extra call sites. Both full unlinked parents
retain their hashes and relocation layout. At parent field +695 in
0x51a6310 and +848 in 0x51a6ad0 the compiler symbol identifies a
134-byte SerializeStructVariant field specialization. Read its existing
caller binding from the parent packet and check it against the direct
call. The helper loads a dword from r15 at 0x526e669 or 0x526eea9
before writing the unsigned value. A bare u32 in place of Plain<u32>
reproduces these results too. Type identity remains unknown. Keeping
the original Asset field and passing [its inner reference](inner.patch)
changes nine fixed bytes in each parent near argument setup.

| Full FDE in ELF VAs | Unlinked equal | Fixed equal | Placed equal |
| --- | ---: | ---: | ---: |
| 0x526e630..0x526e6b6 | 128 | 126/126 | 134/134 |
| 0x526ee70..0x526eef6 | 128 | 126/126 | 134/134 |

Both object PLT32 fields have zero contents, width four and addend -4.
Place write_str at +47 and write_uint at +69 by S - P - 4. Require the
same symbol in the vendored dependency records and a direct call from
0x51a2f70 for borrowed or 0x51a1970 for owned. Reject single-bit flips
at both fields and at the initial opcode. Two clean builds agree, 268
placed bytes raw-equal, zero normalized-only or unmatched over two
helpers. Each has 11 matching decoded CFI rows and no LSDA.
[Log](asset.log) gives the hashes, caller, field, destination and
compiled and target lengths. The borrowed callees still differ in
length. Equal lengths for the owned callees alone give no credit.
The registry labels write_uint with rmp 0.8.15 and the harness uses
0.8.14. Only symbol stem and target binding are inferred here.

## Reproduce

From repository root, use the same Linux x86-64 environment, pinned
harness, Cargo.lock and build flags as the parent (rustc 1.95.0,
ThinLTO, 16 units, --locked --offline, save-temps). Static only.

```sh
P=research/work-items/RE-005-i3912-liquidate-asset-fields
python3 "$P/asset_fields.py" work/plain9-a --build
python3 "$P/asset_fields.py" work/plain9-b --build
python3 "$P/asset_fields.py" work/raw9 --build --scalar
python3 "$P/asset_fields.py" work/asset9-a --build --inner
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Already registered as dependencies in deps-wave-3929. No new window,
twin or gate credit. Next investigate the borrowed write_str and
write_uint size gaps. Nested relocation, data, vtable, allocator,
encoded unwind and whole-ELF identity remain open.
