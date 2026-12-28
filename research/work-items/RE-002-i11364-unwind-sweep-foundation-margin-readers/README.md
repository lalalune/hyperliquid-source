# RE-001 #3906 and RE-002 #11364 · Margin-table readers

Linux x86-64 hl-node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree bace178d7fb. ELF virtual addresses. This comparison
asks which branches of the two margin-table dispatchers share reader
bodies and which require different compiler specializations.

## Six new Foundation unwind records

The two 2,073-byte functions at 0x1923c70 and 0x496c5e0 have equal
unwind fields. Their code differences are confined to decoded external
references. The table lists the displacement offsets for the three
reader calls, the two destinations, body sizes and parsed LSDA lengths
in bytes. Roles are inferred from the compiled Rust symbols.

| Field | Reader | First | Second | Body sizes | LSDA sizes |
| --- | --- | --- | --- | --- | --- |
| +0x136 | MessagePack map | 0x2796500 | 0x596f890 | 1,217 and 1,134 | 61 and 61 |
| +0x1e4 | MessagePack sequence | 0x27ce080 | 0x59b7a30 | 832 and 828 | 57 and 57 |
| +0x4f9 | Copied byte sequence | 0x2805c20 | 0x59afdd0 | 828 and 828 | 73 and 73 |

Only the last pair uses one compiler record for both addresses. The
second MessagePack sequence and the copied byte sequences have equal
length but different exception tables. The latter two reference
locations 0x642e2b8 and 0x649cef8. Both point to 0x4366e1, the
serde_core/src/de/value.rs path. The compiler reproduces line 1096
column 17 and the full path after remapping the vendored prefix.
All six readers already had code comparisons. Only these six of the
16 checked functions belong to the provisional Foundation list.

## Allocation and cleanup

The readers cap their initial reservation at 0x38e3 rows. At 72 bytes
per row this is 14,563 rows, 40 bytes below 1 MiB. All six use growth
slot 0x64e6698, resolved to [0x43bc2f0](../RE-002-i11364-unwind-sweep-foundation-json-maps/).
Both map readers also call 0x3896d80 through 0x64e4ce8. One model
names the conversion `Into::into` and the other names it `take_table`.
The shared address does not establish its original source spelling.

All three paths in each dispatcher reach the same builder, 0x2da0cd0
or 0x4dbb260. The 442-byte builders have matching frame fields and
differ only inside external references. The same comparison succeeds
for six pairs of helpers reached at +0x68, +0xc0, +0xf5, +0x14d,
+0x173 and +0x188. The vector destructor, ring shrink and insertion
sort pairs also match compiler objects. Neither the dispatchers nor
the builders receive new compiler credit here.

The pending-row cleanup functions at 0x27773e0 and 0x5948670 both
occupy 75 bytes. After conditional deallocation using the capacity
at +8, they negate a copy of the word at +32. Only the signed minimum
sets overflow. Nonzero input sets carry. The first layout tests
`jno` then `jae`. The second uses `jo` then `jb`. Their call frame
programs differ. Static branch checks in [replay.py](replay.py)
give these block offsets for valid model inputs.

| Input at +32 | First | Second | Observed action |
| --- | --- | --- | --- |
| 0 | +0x49 | +0x27 | Return |
| 1 and 64 | +0x34 | +0x36 | Deallocate at +40, using 40 bytes per unit |
| 1 shifted left 63 bits | +0x25 | +0x29 | Pass the address at +40 to 0x247d140 or 0x5248380 |

The last two cases fit the ring and tree representations. The second
destructor uses a layout stand-in from the [preallocation build](../RE-001-i3912-p06-l1map-readers-prealloc/).
Matching that symbol cannot identify the original row type. The 94-byte
vector cleanup pair uses the first map visitor's local definition.
The earlier compiler builds for [margin maps](../RE-001-foundation-margin-rmp/),
[JSON](../RE-001-foundation-margin-json/) and [hinted rows](../RE-001-node115-l1map-hinted-margin-rows/)
remain intact.

## Evidence

Change types: non-ui

Test results: [Offline comparison and tests](offline.log) on Linux
x86-64 with Rust 1.95.0, LLVM 22.1.2 and Capstone 5.0.7. Run from the root.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-margin-readers
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_margin_frames_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: [Plan](plan.tsv) covers 32 selected incoming calls.
[Compiler records](records.json) preserve body bytes, aliases, FDE
extents, unwind fields, relocations and constants. [Placement](placements.json)
checks the observed destinations using the original signed addends at
66 direct transfers, 70 slot references and ten data operands. All 7,629
bytes match after placement with no masks. [Unwind results](results.tsv)
compare six fields under the repository comparator, retaining call frame
padding and parsed LSDA bytes. Callers are partial. Unchecked nested
helpers, complete ownership, linked data and whole-ELF identity remain open.

Runtime logs: [Offline log](offline.log). No captured process or Rust
probe ran. No UI, hardware or performance change.
