# RE-001 #3906 · Margin-table ID map in the PerpMeta JSON reader

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline ba7c4626f7. Static analysis only. The question is whether
the 72-byte row in the [foundation map visitor](../RE-001-node115-foundation-owner-evidence/functions.tsv)
contains the converted table or its smaller serialized form.

## Observations

Addresses are ELF virtual addresses. Following the
[margin snapshot analysis](../RE-007-node115-margin-table-snapshot-load/),
the two PerpMeta sites 0x1f00254 and 0x1f00c25 call 0x2d69620.
Its call at 0x2d69855 reaches the complete FDE [0x27969d0, 0x2796c44).
The key call at 0x2796aaa reaches 0x1dbe4c0 and loads a 32-bit result
at 0x2796ab6. The value call at 0x2796ac1 reaches 0x1dbbaf0.
This seed calls the structure reader 0x1f14120 and passes its result
through GOT slot 0x64e4ce8 to 0x3896d80 before returning.
The copy at 0x2796a35..0x2796a79 indexes by 9 times 8 and writes
four 16-byte chunks and one 8-byte tail. The error path at 0x2796b42
drops the rows via 0x23289d0, which advances by 0x48 at 0x2328a08.
At end of input 0x2796b89 calls builder 0x2da0cd0. A returned first
word of 0x8000000000000001 selects the 13-byte string `duplicate key`
at 0x5f7454 and calls 0x2e322d0.

The compiled visitor calls a value seed via its relocation at +0xf2.
Despite the seed mismatch, its relocation at +0x91 names the compiled
MarginTableSerde reader. At 0x1f14120 this reader agrees on 3,331/3,654
raw bytes and 3,318/3,318 outside 84 relocation fields. The CFI and
188 LSDA bytes agree. The field references resolve to collateral_token
at 0x456030, description at 0x5d1df8 and margin_tiers at 0x5d4457.
This [already registered risk reader](../RE-004-i3908-assets-json-struct-readers-wave2a/)
is evidence for the value type and gets no additional credit.

A second path distinguishes the key name. The MessagePack dispatcher
0x1923c70 called at 0x1c3ac5a reaches 0x2796500 at 0x1923da5.
The load at 0x2796641 passes the 13 bytes `MarginTableId` at 0x616a3f
to 0x17e4bb0. After calling 0x1a05030 the reader calls through the
same conversion slot at 0x2796697. [census.py](census.py) checks
these edges and records the bytes in [offline.log](offline.log).

## Inference and comparison

[src/lib.rs](src/lib.rs) uses a nonzero u32 newtype and the MIT
[margin table model](../../../src/node115-risk-margin-table-serde/src/lib.rs)
with the [SmallMap visitor](../RE-001-node115-foundation-smallmap-content-wave5/small_map/src/de.rs).
The probe keeps visit_map out of line. A 64-byte converted table fits the
observed row, whereas the wire object occupies 56 bytes. The JSON body
alone cannot distinguish the newtype from a bare NonZeroU32. An exploratory
bare-key build also matched JSON but gave 1,353 MessagePack bytes.

Two separate builds of the probe and both library inputs gave identical
post-ThinLTO map_rows objects across six units. One selected visitor,
zero raw-identical bodies, one relocation-qualified. 566/628 bytes equal
raw and 564/564 outside 16 four-byte PC32, PLT32 and GOTPCREL fields
with addend -4. The CFI instruction bytes and 52 LSDA bytes agree.
Only 0x27969d0 passes the mask among equal-length target FDEs.
The comparator checks ordered destinations, GOT pointees, unwind PLT slot
and duplicate literal. It rejects a redirected edge even when masking
accepts it, a one-byte shift, either one-byte length change and all
5,024 single-bit mutations.

Seven distinct called functions also agree outside their relocation
fields, including both key helpers, vector growth, duplicate error
construction and three cleanup paths. None receives credit here.
The value seed is 275 vs 242 bytes, with an extra 56-byte copy before
conversion. The builder is 439 vs 442. The MessagePack visitor is
1,193 vs 1,217 bytes. These unequal extents are excluded. The model
uses small storage in its conversion and does not establish the target's
large-table path. Linked placement, nested helper bindings, allocator,
panic paths, personality, full type identity and whole-ELF equivalence
remain open. No gate change. Next isolate the temporary copy at the
conversion boundary and retest the MessagePack frame size.

## Reproduce

At repository root on Linux x86-64 with the locked dependencies available
offline. Python 3.12.3, pyelftools 0.33, GNU binutils, rustc 1.95.0.
Use fresh output directories. The first build supplies the locked rlibs
for [build.sh](build.sh). Neither probe nor target is executed.

```sh
set -eu
d=research/work-items/RE-001-foundation-margin-json
python3 -B research/work-items/RE-001-foundation-map-json/stage.py work/rows15
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path work/rows15/Cargo.toml --target-dir work/rows15a
for i in c d; do taskset -c 0-4 bash "$d/build.sh" work/m24$i work/rows15a; done
python3 -B "$d/census.py" work/m24c work/m24d > work/margin-replay.log
cmp "$d/offline.log" work/margin-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
for pair in '27969d0 2796c44' '2796500 27969c1' '1dbbaf0 1dbbbe2' '23289d0 2328a84'; do
  set -- $pair
  objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
```

Append --write to the census command to regenerate census.json and
bodies.bin. Run `python3 -B "$d/register.py"` once before `make catalogue`.
