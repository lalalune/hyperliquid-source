# RE-009 #3923 · ABCI checkpoint required f64 fields

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 1127ba75e3. Static analysis, ELF VAs. The required
control from [the optional writer](../RE-009-i3923-abci-option-f64-field/)
suggested a separate specialization. How does key length affect it?

## Observations

Both .text FDEs check byte +11 of the serializer. Unnamed mode
branches directly to 0x4199450 with the value in xmm0. In named
mode each spills the value, calls 0x41c6110 to write the key,
restores xmm0 and tail branches on success (rax == 2). The other
arm writes the high-bit tag and the two result words.
0x3d32d20 passes rcx as the key length. 0x3d336f0 sets edx to three
at 0x3d33701. The following direct calls were checked in their
enclosing FDEs. The offset is relative to r15 in that caller.

| Caller | Site | Offset | Key | Writer |
|---|---|---|---|---|
| 0x3c13960 | 0x3c14d32 | 0x2700 | max_order_distance_from_anchor | 0x3d32d20 |
| 0x3c13960 | 0x3c14f51 | 0x2718 | max_hlp_withdraw_fraction_per_day | 0x3d32d20 |
| 0x3d36020 | 0x3d36433 | 0x70 | delay_scale | 0x3d32d20 |
| 0x3d30d90 | 0x3d3131e | 0x340 | gms | 0x3d336f0 |
| 0x3d30d90 | 0x3d31342 | 0x348 | vms | 0x3d336f0 |

## Reproduce

From checkout root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e). Use two new directories.
Only compilation and static reads take place.

```sh
p=research/work-items/RE-009-i3923-abci-required-f64-fields
b=research/work-items/RE-009-node115-abci-rmp-f64-serialize-field/probe
cargo +1.95.0 fetch --locked --manifest-path "$b/Cargo.toml"
python3 -B "$p/rebuild.py" work/fields-a
python3 -B "$p/rebuild.py" work/fields-b
python3 -B "$p/verify_fields.py" work/fields-a work/fields-b >work/fields.log
cmp "$p/offline.log" work/fields.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[rebuild.py](rebuild.py) reuses the required variant of the MIT
optional-field harness with locked rmp 0.8.14 and rmp-serde 1.3.0.
ThinLTO, 16 codegen units, release opt-level 3, overflow checks,
four jobs and -Csave-temps. The derived Rust structs supply mixed,
three-byte and four-byte key sets. Extra names keep the enclosing
writers distinct and imply no other node fields. First capture used
--save on verify_fields.py. From the base use `bash "$p/register.sh"`
and `make catalogue` to reproduce the two shard entries.

## Comparison and limits

Both independent builds give the same compiler bytes. Each STT_FUNC
matches just one same-sized FDE outside three four-byte PLT32 fields
with addend −4. Before placement [0x3d32d20,0x3d32d7a) agrees on
81/90 raw and 78/78 fixed bytes, [0x3d336f0,0x3d3374f) on 86/95
and 83/83. Using the separate 0x3d34dd0 writer as the destination
witness for both scalar branches and the string call yields 90/90
and 95/95 raw. Both CIEs match and both 44-byte FDEs match after
placing CIE distance and initial PC. Neither has an LSDA.

The four-byte-key build differs only at +18 outside relocations.
One low bit changed at each of the 185 positions fails the placed
comparison. Only the 24 displacement bytes survive masking.
Both one-byte-short and one-byte-long controls fail for each body.
[census.json](census.json) stores target and control bytes, callers,
hashes, unwind records and helper comparisons. [bodies.bin](bodies.bin)
holds the unplaced compiler bytes. See [offline.log](offline.log).

The 486-byte scalar helper matches outside relocations. The string
writer gives 1117 versus 1270 bytes here. No additional helper
credit. Constant propagation explains the two calling conventions
in the probe. Original names, units, all containing types and complete
link identity remain open. No gate change.
