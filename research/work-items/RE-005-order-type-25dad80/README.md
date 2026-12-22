# RE-005 #3912 — OrderTypeWire and the two MessagePack writers

Component action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 485a9c7ab9. Static comparison only. No progress gate change.
The question is how the order field named `t` selects the limit or trigger
representation for the two vector writer layouts.

## Evidence

Half-open virtual addresses in .text follow. Subtract 0x1000 for file
offsets here. Each interval is a complete FDE, equal in length to the
compiled function. The raw column compares unlinked Rust object bytes.

| Inferred role | VA range | FDE | Raw | Outside RELA | Fields |
|---|---|---|---:|---:|---:|
| Owned OrderTypeWire | 0x25dad80–0x25db0c3 | 0xd2b618 | 792/835 | 791/791 | 11 |
| Borrowed OrderTypeWire | 0x25db0d0–0x25db1e2 | 0xd2b654 | 240/274 | 238/238 | 9 |
| Owned Tif | 0x25da5c0–0x25da91f | 0xd2b598 | 815/863 | 815/815 | 12 |
| Borrowed Tif | 0x25da920–0x25da9c5 | 0xd2b5c4 | 135/165 | 129/129 | 9 |

Only the first two rows are new. Both are relocation-qualified, zero
raw-equal, zero unmatched among the selected two. The two Tif callees
already belong to orderbook and receive no additional credit.

The field writer 0x293d490 tests the flag at +27, stores the byte 0x74
when named, and jumps at 0x293d4d4 to 0x25dad80. The order record's
call at 0x28937b4 goes to 0x2940140, which tests +11, references the
one-byte key at 0x5fe98e and tail-jumps at 0x294017c to 0x25db0d0.
These are jumps after register restoration, so counting direct calls
alone misses both edges. The latter route agrees with the
[order packet](../RE-005-node115-order-signing/README.md).

Both parents compare byte 9 with 2. Equality selects limit. The owned
writer emits 81 a5 and limit, then a singleton map (81) or array (91)
according to the flag at +27. Only the map gets the a3 tif key. The
alternative starts with 81 a7 and trigger. These strings appear as
little-endian stores, including overlapping stores for trigger. The
borrowed writer references OrderTypeWire at 0x5f17fe, limit at 0x5f14f1
and trigger at 0x5f14f6 with lengths 13, 5 and 7. It passes indices 0 and
1 to different variant methods. The tif key at 0x5f14a3 is conditional
on +11. At 0x25db146 a write result other than 2 takes the error path.
The Tif call result is tested against 0x8000000000000004 at 0x25db15a.
Both Tif tables resolve all five labels in Alo, Ioc, Gtc, FrontendMarket,
LiquidationMarket order. See [census.json](census.json) for stack and
register recovery programs, wrapper bytes, table offsets, per-operand
destinations and raw differences.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Cargo 1.95.0, Python 3.12.3 and pyelftools 0.33, run

```sh
p=research/work-items/RE-005-order-type-25dad80
bash "$p/build.sh" work/otype149a
bash "$p/build.sh" work/otype149b
python3 -B "$p/census.py" --builds work/otype149a work/otype149b
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -M intel --start-address=0x25da5c0 --stop-address=0x25db1e2 artifacts/node/115/hl-node
```

Use fresh output directories. Adding `--write` to the two-build command
regenerates bodies.bin and census.json after comparing builds. To register
on a base missing the parents run `python3 -B "$p/register.py"` then
`make catalogue`. Only the action-wire shard receives windows.

## Implementation and comparison

The driver takes the MIT serializer types from
`src/node115-alt-trading-action-serialize/src/types.rs` lines 194–257
(SHA-256 2199f195a3fe3005af376426f33f4c7efe3c4c137d720c0d6cea6faa35c4f528).
It uses the existing RE-010-alt-action-deserializers harness lock
(f9a1bc644d84934a88f5525dfab519d6ab5a1072745a780bbb8b9804c8f06655)
for offline dependencies. ThinLTO, optimization 3 and overflow checks
are common. The owned profile uses 16 codegen units. The borrowed profile
uses 12, keeps both variant methods out of line in a private build copy
of rmp-serde 1.3.0 and uses an LLVM inline threshold of 150. The driver
retains their typed function pointers. These are experimental build
choices. Neither executable is run.

Both clean builds gave identical records and object bodies. Only four-byte
PC32 and PLT32 fields from the object with addend -4 are masked.
The verifier resolves every target operand, checks local linked symbols,
strings and switch tables, and reconstructs the target displacements as
a separate check. It compares CIE and FDE bytes excluding CIE distance
and initial PC, with no LSDA. A same-size 274-byte sibling reads +27
instead of +11 at byte 94 and fails. A low-bit flip at every byte either
fails comparison or changes the resolved destination. One-byte truncation
and extension are rejected. See [offline.log](offline.log).

## Results and limitations

The selected parent total is 1,032/1,109 raw and 1,029/1,029 fixed.
The limit paths reach the corresponding compiled Tif symbols, including
the borrowed writer's shared write_str edge. Other callees remain open
in these builds. Local/target lengths are 972/889 for Trigger, 242/195
for struct variant, 160/143 for newtype variant and 539/1184 for write_str.
Reserve has equal length only. No indirect call or vtable is needed in
these four bodies. Global placement, helper equivalence, trigger price
formatting, behavior and whole-ELF identity are outside the claim.
Next check whether the borrowed writer profile can reproduce the
0x227bbb0 newtype helper together with its payload call.
