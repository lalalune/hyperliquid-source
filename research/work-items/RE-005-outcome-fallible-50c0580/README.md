# RE-005 #3912 · Fallible MessagePack outcome payloads

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8fd44d014f with the [owned writer packet](../RE-005-outcome-owned-50c01d0/).
Do the second settlement and question writers and the two template
writers use the same fallible reservation pattern?

## Evidence

All addresses are ELF VAs. The six E8 sites below are in RE-010
Action serializer FDEs. [offline.log](offline.log) retains the
instruction bytes and enclosing starts. End addresses are exclusive.

| Inferred payload | Calls | FDE | Raw equal | Fixed equal | Fields |
|---|---|---|---:|---:|---:|
| OutcomeSettlement | 0x53007f8 | 0x50c0580..0x50c085e | 665/734 | 650/650 | 21 |
| Template | 0x50c925d, 0x52fed68 | 0x50c1ef0..0x50c2317 | 957/1063 | 939/939 | 31 |
| PricedTemplateInstance | 0x50c8dbb, 0x52ffbc8 | 0x50c9870..0x50c9a86 | 491/534 | 482/482 | 13 |
| RegisterTokensAndQuestion | 0x52ff878 | 0x50cb080..0x50cb354 | 659/724 | 644/644 | 20 |

At 0x50c05b6 and 0x50c05bf two equality branches on capacity
and length lead to different slow paths. The first calls 0x5963650
at 0x50c07d8 and can return an error containing 0x2600000003.
The second calls 0x5963a10 at 0x50c0823. Success stores 0x85 at
0x50c05ca. For array mode 0x50c05e0 calls 0x57ceba0 with length 5.
The same two growth destinations recur in each of the other writers.

In Template, 0x50c1fca takes the role at +0x68 and the parent
string uses +0x78 and +0x80. SideMap at 0x91b3d1 reaches the same
newtype helper 0x52f3ba0 at 0x50c20ae and 0x50c0763. Both template
writers use UnvalidatedCollection at 0x935e60 but the keywordToHint
and keywordToValue calls reach different FDEs, 0x52f9560 and 0x52f2810.
The latter reads the map at +0x30 of PricedTemplateInstance.

## Implementation and comparison

[main.rs](main.rs) adapts the MIT owned probe, outcome.rs and the
L1Map iterator from src/node115-alt-trading-action-serialize/src/types.rs.
[build.sh](build.sh) exposes the existing rmp-serde 1.3.0 FallibleWriter
in a disposable copy for direct monomorphization. It inlines the struct
opening, tuple element, unknown-length conversion and rmp 0.8.14 map
length and outlines array length, integer, string, tuple and sequence end.
The writer uses try_reserve before extend_from_slice. The plain borrowed
Vec control yields 625, 939, 431 and 618 bytes respectively. A BTreeMap
alone gives 1,057 bytes for Template, with the role at +0x48. It still
fits the priced payload. Inlining write_marker keeps all extents but
changes fixed byte +84 in the priced writer.

Two clean builds agree on [compiler bytes](bodies.bin) and
[records](census.json). Four relocation-qualified, zero raw-equal,
zero extent mismatches. 2,772/3,055 raw and 2,715/2,715 fixed.
[census.py](census.py) checks all 85 four-byte PC32/PLT32 operands
(addend -4), literal bytes, E8 destinations, symbol roles, complete
STT_FUNC sections, CFI rows, absence of LSDA, ±1 lengths and a
one-bit change at every position. No vtable operand identified.

Only finish_grow and reserve qualify among the ten distinct direct
helper targets in these builds. The children build removes three
rmp outlining hints, inlines serialize_tuple and outlines collect_seq.
It separately matches SideMap and both keyword helpers outside their
fields with equal decoded CFI and no LSDA. Their tuple end, collectors
and primitive writers still differ. This identifies compatible model
specializations, with no proof of the original nominal types, joint
linkage, complete unwind encoding or whole-ELF identity. No caller,
helper or twin credit. No change to any gate. Next isolate the named
outcome vector at 0x52f46c0 and its 0x50bc720 element writer.

## Reproduce

From repository root on Linux x86-64 with fresh output paths, Python
3.12, pyelftools, GNU binutils 2.42 and Rust/Cargo 1.95.0. Locked
offline rmp0814 dependencies, opt-level 3, checked overflow, ThinLTO,
three codegen units. Neither probe nor captured binary runs.

```sh
p=research/work-items/RE-005-outcome-fallible-50c0580
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --no-show-raw-insn --start-address=0x50c0580 --stop-address=0x50c085e artifacts/node/115/hl-node
python3 -B research/work-items/RE-005-i3912-liquidate-rmp/liquidate.py work/base72 --build --control
bash "$p/build.sh" work/base72 work/f72
python3 -B "$p/census.py" work/f72 >work/fcheck72
diff -u "$p/offline.log" work/fcheck72
python3 -B tools/byte_window_overlaps.py
```

Add `--write` to regenerate and `--register` for register_census_delta
and byte_windows_io registration in fp-action-wire.json. Then run
`make catalogue` and `make verify catalogue-check`.
