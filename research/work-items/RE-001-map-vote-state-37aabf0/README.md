# RE-001 #3906 · How is a 304-byte vote row cleaned up by 0x37aabf0?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 7ad92dfce3cbb45d412a6e392d7711c0dfbe598f. Static
only. One complete base L1Map visitor, no gate or denominator change.

## Evidence

At ELF VA 0x3c7b2c1 the caller starting at 0x3c7b1d0 calls
[0x37aabf0, 0x37aae7d). This FDE initializes an empty vector and calls
0x3f536d0 for the next element. The check at 0x37aac86 takes 135 to
the error branch. Tag 134 at 0x37aac9f finishes the sequence and
passes the rows to 0x3cc0bb0. Other rows use 304-byte copies through
the memcpy import and a vector capacity check. The duplicate-key path
at 0x37aadb9 loads the 13-byte message and calls 0x46f3240.

The ordinary error loop calls 0x3d919d0 on the key, then 0x3d86ec0
at row +240. The first destructor maps tags below 20 to case 77,
subtracts 20 otherwise, then indexes a 110-entry table at 0x7be0dc
when the result is at most 109. Every table destination relative to
the start agrees with the independent vote action destructor. The
value destructor tests two ring/tree tags at +0 and +32. The ring
frees multiply capacities by 32 and 20. This supports the two-map
value hypothesis in [the vote map study](../RE-001-node115-alt-vote-maps/README.md).
The concrete names of the voters and values are uncertain.

The landing pad at 0x37aaddc uses 0x36d58a0 for the pending pair.
The cleanup loop calls 0x3d89ef0 for stored pairs. Both match the
66-byte pair destructor outside five fields. Their key/value callees
differ (0x36ddf40 and 0x36d1fe0 versus 0x3d919d0 and 0x3d86ec0).
The replay checks both destination lists. No helper gets another window.

## Implementation and comparison

[build.sh](build.sh) reuses the repository's MIT
[P06 visitor](../RE-001-node115-p06-l1map-readers/harness/l/src/l1.rs)
and [derived ordering](../RE-001-node115-alt-vote-ordering/src/action.rs).
It adds Serde derives to scratch copies. The adapter for maps inside
the vote key simply collects pairs into a tree. This tests layout and
code generation only. The key decoder, variant names and nested map
validation are not claimed as wire-compatible. [rows.rs](rows.rs)
uses 32- and 20-byte keys with unit values, and additional readers
of the key and value separately. Omitting both additional readers
in an exploratory build gave a 621-byte visitor calling the pair
destructor in the ordinary loop.

Two clean rustc 1.95.0 builds, locked offline dependencies, 16 reader
codegen units, opt-level 3, overflow checks, ThinLTO and experimental
thresholds as in the script give identical [bytes](bodies.bin) and
[records](census.json). The single visitor has 580/653 raw equal and
573/573 equal outside 20 disjoint PC32, PLT32 and GOTPCREL fields
(four bytes each, addend -4). The replay checks each target displacement,
GOT bindings including memcpy GLOB_DAT, literal, caller, FDE extent,
CFI excluding CIE distance, PC and LSDA pointer, and 84 LSDA bytes.
Every single-byte XOR-1 change including in operand fields, shortening
and extending the body fail. The Rust tests cover layout, zero and one
row, duplicate key, missing fields, bad tag and a malformed second row.

## Results and limitations

[Offline results](offline.log) give one relocation-qualified visitor,
zero raw-identical visitors. Six distinct helper bodies agree outside
relocations, counting the repeated value destructor once. The element
reader is 1074 vs 1115 bytes, constructor 570 vs 9346, and JSON error
helper 110 vs 123. Further nested calls, remaining helper data, vtables,
runtime resolution, CIE/personality and linked placement remain open.
Next test the real action field decoders against 0x3f536d0.

## Reproduce

At repository root on Linux x86-64 with Python 3.12.3, pyelftools 0.33
and binutils 2.42. Use fresh output directories. Only synthetic tests
execute. Add --write to census.py to regenerate comparison files.

```sh
d=research/work-items/RE-001-map-vote-state-37aabf0
bash "$d/build.sh" i15c
bash "$d/build.sh" i15d
python3 -B "$d/census.py" work/i15c work/i15d
cargo +1.95.0 test --offline --locked --manifest-path work/i15c/harness/Cargo.toml -p p06rows -j4 --target-dir work/i15vtest
(cd "$d" && sha256sum -c MANIFEST.sha256)
for va in 37aabf0:37aae7d 3d919d0:3d91d01 3d86ec0:3d86fd4 36d58a0:36d58e2 3d89ef0:3d89f32; do
  objdump -d -Mintel --start-address=0x${va%:*} --stop-address=0x${va#*:} artifacts/node/115/hl-node
done
readelf -Wr artifacts/node/115/hl-node | grep 00000000064df508
python3 -B "$d/register.py"
make catalogue
```
