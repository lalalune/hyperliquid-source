# RE-001 #3906 · PerpMeta MessagePack margin table map

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8310eb9258. Can the conversion call in the MessagePack
negative control of [margin-json](../RE-001-foundation-margin-json/)
be recovered without the extra copy of the wire record?

## Observations

ELF VAs. The PerpMeta call at 0x1c3ac5a reaches 0x1923c70.
Its call at 0x1923da5 reaches the complete visitor FDE
[0x2796500, 0x27969c1). The visitor calls 0x17e4bb0 at 0x2796648
with the 13 bytes `MarginTableId` at 0x616a3f. The wire reader
0x1a05030 returns to the discriminant check after 0x279666f.
At 0x2796697 the successful path calls through 0x64e4ce8 to
0x3896d80. The JSON seed 0x1dbbaf0 uses the same conversion slot
at 0x1dbbbb8 after a different reader, 0x1f14120. The separate
[MessagePack visitor](../RE-001-node115-foundation-margin-table-rows/)
at 0x37426b0 shares the slot too, with a different size (1,143),
reader, builder and literals.

Growth at 0x27967d3 uses 0x64e6698 to 0x43bc2f0. The builder at
0x2da0cd0 is called at 0x2796805. Its failure uses the 13 bytes
`duplicate key` at 0x5f7454 and 0x18bdb30. Pending row cleanup
calls 0x27773e0. The vector cleanup call at 0x27969ae resolves to
0x2779620. The corresponding object relocation names the local
94-byte definition in unit 2. The same name in unit 1 has 255 bytes.

## Implementation and comparison

[build.sh](build.sh) stages the MIT margin wire model, implements
the consuming conversion directly as Into and maps the decode result
through it. [rows.rs](rows.rs) isolates the MessagePack root with
three codegen units. This removes the temporary copy before conversion.
NonZeroU32 and a 72-byte pair are consistent with this build. The exact
source types and the original trait implementation remain inferred.

Two clean builds agree across all three map objects and the margin
object. [bodies.bin](bodies.bin) holds the original compiled visitor.
1,142/1,217 bytes agree raw and 1,141/1,141 outside 19 four-byte
PC32, PLT32 and GOTPCREL fields, each with addend -4. The FDE
instructions agree allowing trailing alignment NOPs and all 64 LSDA
bytes agree. [census.json](census.json) retains raw differences,
destinations and helper comparisons. Only this FDE matches outside
fields. Substituting either literal, the wire reader or builder from
0x37426b0 survives masking and fails binding. The verifier also
rejects a one-byte shift, lengths 1,216 and 1,218 and all 9,736
single-bit changes.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, binutils, rustc 1.95.0.
Run at the root with locked dependencies cached and fresh output
paths. Static analysis and compilation only. No target or probe execution.

```sh
set -eu
d=research/work-items/RE-001-foundation-margin-rmp
p=research/work-items/RE-001-node115-vote-tracker-map-28023d0
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=5 RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' \
  taskset -c 0-4 cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path "$p/Cargo.toml" --target-dir work/deps74
for i in a b; do taskset -c 0-4 bash "$d/build.sh" work/mifinal74$i work/deps74 3; done
python3 -B "$d/census.py" work/mifinal74a work/mifinal74b >work/mireplay74.log
cmp "$d/offline.log" work/mireplay74.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2796500 --stop-address=0x27969c1 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x23289d0 --stop-address=0x2328a84 artifacts/node/115/hl-node
```

Append --write to the Python invocation to regenerate the census and
body. Initial registration uses `python3 -B "$d/register.py"` and
`make catalogue`.

## Remaining gaps

No raw-identical visitor or helper credit. [offline.log](offline.log)
records the key reader (745/768 raw), custom error (106/122) and both
cleanup witnesses (63/75 and 78/94) matching outside fields. At
0x2328a55 the unwind path adjusts rbx by 0x20 before walking the
remaining rows at stride 0x48. The adjustment is 0x28 in the
object, the sole unmasked difference in 180 bytes. The wire reader
(6,741 vs 6,813), conversion (623 vs 315), growth (94 vs 100) and
builder (4,019 vs 442) differ. The tier layout, transitive calls,
data, allocator, vtables, personality and whole-ELF identity remain
open. No gate change.
