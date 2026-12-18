# RE-001 #3906 · ActionDelayer delayed_actions visitors

Foundation. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9a7dff5d02. Do both MessagePack sequence paths and the JSON
sequence share the same 40-byte row and 328-byte element cleanup?

## Observations

Each extent is a complete .eh_frame FDE, given as ELF VAs. The
ActionDelayer labels in 0x1bdd100 and 0x1f42c60 both say six fields.
Both reference delayed_actions. The first calls 0x18f38a0 at 0x1bdd2e2
and 0x1bdd485. The second calls 0x2d89740 at 0x1f434b9 and 0x1f435fd.

| FDE | Caller site | Seed | Raw equal | Outside fields | Fields | LSDA |
|---|---|---|---|---|---|---|
| 0x27e3bc0..0x27e3ebd | 0x18f3d98 | 0x264d290 | 686/765 | 685/685 | 20 | 80 |
| 0x27e81f0..0x27e84cb | 0x18f3a83 | 0x1c09020 | 660/731 | 659/659 | 18 | 68 |
| 0x2806dd0..0x280702b | 0x2d89831 | 0x1de2800 | 541/603 | 539/539 | 16 | 64 |

At 0x1de292c the key path goes through 0x1e3e040 to 0x26f99a0,
which references chrono's naive time implementation. The value call
at 0x1de29fd goes via 0x1e3d700 and 0x2675fd0 to the six-field
DelayedAction reader 0x1f5ab90. The multiplier at 0x2676030 is 328.
Both cleanup multipliers in 0x22f9b80 agree. The three visitors share
growth through 0x64e64f8, builder 0x2d9e630, element drop 0x22f9b80,
pair drop 0x2774f80 and vector drop 0x2777430.

## Model, controls and limits

The MIT RE-008-fam-a-order-decoders exchange records and the wave5
SmallMap model instantiate Time and Vec<DelayedAction>. The JSON
StrRead and MessagePack ReadRefReader roots also generate the
copied-byte sequence arm, whose element reader rejects a byte where
a pair is expected. No claim that malformed input can produce rows.
The harness asserts the two sizes. An earlier 328-byte stand-in with
a byte vector reproduced the JSON seed and missed all three visitors.
Five codegen units yielded a 747-byte array visitor. Eight yielded
the three full bodies in two fresh builds.

Three relocation-qualified bodies, zero raw-equal. 1887/2099 raw,
1883/1883 outside 54 four-byte PC32, PLT32 and GOTPCREL fields with
addend -4. The replay checks CFI and 212 LSDA bytes, each destination,
the duplicate key literal and the count-overflow location. The
serde_core source path differs, with matching value.rs line 1096,
column 17. One-byte shifts and three non-field flips per body fail.
Each displacement flip and a seed substitution per body pass masking
and fail binding. offline.log includes signed field values.

The three seed bodies, growth and vector drop qualify separately.
The comparison of the builder is 3049/459 compiled/target bytes and
the element and pair drops are each 209/195. No helper credit.
Chrono parsing, nested action semantics, recursive calls, allocator,
vtable, data, link and whole-ELF identity remain open. Next compare
the two 195-byte cleanups. No gate change.

## Reproduction

Run at repository root on Linux x86-64 with rustc 1.95.0, Python 3
with assertions, Capstone, pyelftools and GNU c++filt. The check builds
twice in fresh directories, locked offline release with ThinLTO, v0
symbols and saved objects. Neither probe nor captured node is run.

```sh
p=research/work-items/RE-001-node115-action-delayer-27e3bc0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" >work/delay-replay.log
cmp "$p/offline.log" work/delay-replay.log
python3 tools/byte_window_overlaps.py
```

Initial capture uses delays.py on a fresh build's release/deps with
--write. Register with RE-008-alt-state-decoders/census.py --packet
"$p" --register and make catalogue.
