# RE-001 #3906 · How do the map readers release an unfinished row?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 53e331988e8d25996765dfb62ea4a65989809ac9 with the same
P06 harness as 89f47d1777 used for the first two builds. Static
comparison of eight complete L1Map sequence visitors. No gate change.

## Evidence

ELF virtual addresses, exclusive ends. Each caller is a verified E8
inside a decoded caller FDE. The codec names are inferred from the
matching Rust instantiations. Counts refer to the entire callee FDE.

| Call site | Start | End | Row bytes | Reader | Raw equal / length | Equal outside fields |
| --- | --- | --- | ---: | --- | ---: | ---: |
| 0x3ca5311 | 0x377fb30 | 0x377fdeb | 80 | JSON | 640/699 | 635 |
| 0x3126503 | 0x3786a50 | 0x3786dcb | 80 | MessagePack | 822/891 | 819 |
| 0x3126818 | 0x3787c70 | 0x3787fdd | 80 | copied bytes | 801/877 | 797 |
| 0x31e6cb8 | 0x378adf0 | 0x378b1bd | 96 | copied bytes | 897/973 | 893 |
| 0x322dd48 | 0x378e040 | 0x378e4c3 | 160 | copied bytes | 1076/1155 | 1071 |
| 0x3c7e361 | 0x3792790 | 0x3792a8b | 96 | JSON | 705/763 | 699 |
| 0x322da33 | 0x379f730 | 0x379fb9e | 160 | MessagePack | 1061/1134 | 1058 |
| 0x31e69a3 | 0x37b5d20 | 0x37b610b | 96 | MessagePack | 934/1003 | 931 |

The allocation limits at 0x3786a69 and 0x378ae11 are 0x3333 and
0x2aaa, respectively, consistent with one MiB divided by the stride.
JSON starts empty. All eight reference the same 13 bytes at 0x79dce8
on duplicate key. The copied-byte paths use the Serde counter overflow
location at 0x6473f88. The replay compares the path suffix and line
1096 column 17, leaving build-root differences open.

For 80-byte rows, the stored pair goes to 0x3d833b0 and the pending
value to 0x36df980. Their 314-byte bodies have the same six relocation
destinations. They read the nested store at +24 and +16 respectively.
For 96-byte rows, the ordinary and unwind loops at 0x37b602d and
0x37b60bc call 0x3d89580. The intervening landing pad at 0x37b6099
calls 0x36d2630. The 362-byte destructors start at +32 and +0 within
their respective arguments. Ring capacity multipliers are 32 and 20.
The final nested cleanup calls differ (0x3d82690 and 0x36ce010).
Both vector destructors call the stored-pair variant twice.

In the 160-byte case, 0x379fac0 and 0x379fb4f call 0x3d95770
with a stored pair. At 0x379fb2c the pending value goes to 0x36dc730.
Both 219-byte bodies and the vector destructor at 0x36cee50 match
outside fields. The limit is 0x1999 rows. Both visitors refer to the
memcpy GLOB_DAT slot at 0x64df508. The [earlier negative comparison](../RE-001-map-cleanup-379f730/README.md)
is unchanged. [wide.rs](wide.rs) keeps that 32-byte key, two strings,
40-byte nested map rows and six-word tail as hypotheses.

## Implementation and comparison

[rows.rs](rows.rs) uses layout models. A has an unsigned 64-bit key,
optional word, map and set. B compares 20 bytes before an unsigned
word, with the word physically first, and contains two maps. The
builders at 0x3cba0a0 and 0x3cb3740 and comparisons around 0x4371fd7
and 0x436dacb motivate the ordering. Names, actual nested types, field
encodings and the original build graph remain unknown.

[build.sh](build.sh) uses the repository's MIT P06 L1Map and locked
vendored dependencies. The scratch copy passes Vec::push through a
typed append function pointer. Extra append users share each value
with a different key. Additional tree iteration users affect inlining.
These are compiler experiments. With direct append calls in the
96-byte probe the pending row also went to pair drop and the reader
at 0x37b5d20 differed in 702 bytes outside fields. Before adding the
second 40-byte tree consumer, the 80-byte MessagePack visitor measured
808 instead of 891 bytes. At threshold 270 the wide readers
measured 1057 and 1075 bytes. No compiler output was edited.

The two profiles each had two fresh rustc 1.95.0 builds (59807616e, opt-level 3, checked overflow,
ThinLTO, 16 library codegen units, inline thresholds 270 for rows and 210 for wide) gave the
same [object slices](bodies.bin) and [comparison](census.json).
The eight STT_FUNC extents cover 7,495 bytes, 6,936 raw equal and
6,903/6,903 equal outside 148 disjoint four-byte PC32, PLT32 and
GOTPCREL fields with addend -4. Zero whole bodies are raw identical.
All eight qualify after checking each operand destination and GOT binding.
The replay checks FDE bytes excluding CIE distance, start and LSDA
pointer, and compares the complete source LSDA at the target pointer.
Every one-byte XOR-1 mutation, including operand changes, fails the
combined check. So do truncated and extended bodies. Synthetic tests
cover row offsets, caps, empty and truncated sequences, byte dispatch,
distinct keys, duplicate keys and a malformed second row in both codecs.

## Results and limitations

[Offline results](offline.log) cover 19 distinct helper addresses equal
outside source fields, including the two tuple readers at 0x32164c0 and
0x3055010. For each, both adjacent switch tables (225 and 18 entries)
agree at every relative destination. The second reference has addend
896. No helper or alternative body gets a window here. JSON element
helpers differ in size (935/986 and 1025/1072 source/target).
The wide tuple reader at 0x31ddc10 is 2684/3853. Constructor
0x3cb3740 is 502/503. The 562-byte 0x3cba660 differs at 194 unmasked
positions and 0x3cba0a0 differs at 149 over 511 bytes. Next resolve the latter's sorting and tree construction
paths. Further helper edges, non-switch data, vtables, personality,
linked placement, runtime behavior and component identity remain open.

## Reproduce

At repository root on Linux x86-64 with Python 3.12.3, pyelftools 0.33,
GNU binutils 2.42. Only the independent test harness executes. Use
fresh directories and add --write to census.py to regenerate evidence.

```sh
p=research/work-items/RE-001-map-pair-cleanup-37b5d20
bash "$p/build.sh" i16a
bash "$p/build.sh" i16b
bash "$p/build.sh" i16c wide
bash "$p/build.sh" i16d wide
python3 -B "$p/census.py" work/i16a work/i16b work/i16c work/i16d
cargo +1.95.0 test --offline --locked --manifest-path work/i16a/harness/Cargo.toml -p p06rows -j4 --target-dir work/i16test
cargo +1.95.0 test --offline --locked --manifest-path work/i16c/harness/Cargo.toml -p p06rows -j4 --target-dir work/i16wtest
(cd "$p" && sha256sum -c MANIFEST.sha256)
for va in 378e040:378e4c3 379f730:379fb9e 377fb30:377fdeb 3786a50:3786dcb 3787c70:3787fdd 378adf0:378b1bd 3792790:3792a8b 37b5d20:37b610b 3d833b0:3d834ea 36df980:36dfaba 3d89580:3d896ea 36d2630:36d279a 3cba0a0:3cba29f 3cb3740:3cb3937 4371fc0:4372010 436dab0:436db00; do
  objdump -d -Mintel --start-address=0x${va%:*} --stop-address=0x${va#*:} artifacts/node/115/hl-node
done
python3 -B "$p/register.py"
make catalogue
```
