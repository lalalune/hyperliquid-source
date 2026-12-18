# RE-001 #3906 · MessagePack vote map at 0x27f8dd0

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9a7dff5d02. Can one build distinguish the fourth visitor from
the MessagePack sibling 0x2818590 despite shared instruction bytes?

## Observations

The full FDE spans [0x27f8dd0, 0x27f9078). The checks reuse dispatch
and ELF readers from RE-001-foundation-optional-text-281be30. The
writer and reader tables identify iii and ppp at positions 102 and
109. Both MessagePack arms reach 0x21cf140. Via 0x2125cc0 and
0x1fc0070 the call at 0x1fc00f6 selects this visitor. The ggg arm at
index 100 instead reaches 0x2818590. offline.log records each edge.

The tuple reader 0x21e9a00 calls 0x2121af0 and 0x200cd60 at
0x21e9b75 and 0x21e9c73. The constructor at 0x2dacee0 reaches
0x23b07e0 at 0x2dad036. The growth slot 0x64e6528 resolves to
0x43bc3d0. Relative to 0x2818590, exactly these three fields
(indices 2, 3 and 6) change destination and object symbol. Growth
slots have equal referents. The two drops retain shared symbols.

## Interpretation and controls

The MIT optional-text harness already instantiates Coin for JSON and
Key for both codecs. build.sh adds one MessagePack Coin use to the
temporary source. The wrappers model the observed sharing pattern.
The original key types remain unknown. The explicit signed capacity
model gives JLE at +0x1c2, while plain String produces JE and the
Option<String> control measures 685 bytes.

Two independent builds each emit distinct Coin and Key functions with
equal text. Only 0x27f8dd0 is counted. 625/680 raw bytes and 624/624
outside 14 four-byte PC32, PLT32 and GOTPCREL displacements with addend
-4 agree. Both destination list swaps, the three separate substitutions,
680 low-bit mutations, one-byte shifts and both length changes fail.
The duplicate key literal and unwind PLT import agree. Replay checks
CIE, personality slot, FDE instructions and 28 LSDA bytes with link
fields resolved separately and trailing zero CFI alignment permitted.

Growth, custom error and vector drop agree outside helper fields.
Tuple reader, constructor and pair drop measure 1206/1207, 475/435
and 48/53 compiled/target bytes. No helper, sibling or extra source
credit. Recursive bindings, allocator, vtables, data and full ELF
identity remain open. Next isolate the tuple reader's one-byte gap.
No gate change.

## Reproduction

Linux x86-64, rustc 1.95.0, Python 3 with assertions, Capstone,
pyelftools and GNU c++filt. From the repository root, use fresh
directories. The shared build uses locked offline release, ThinLTO,
64 codegen units, saved objects and a no-op linker. Static only.

```sh
p=research/work-items/RE-001-node115-vote-text-rmp-27f8dd0
(cd "$p" && sha256sum -c MANIFEST.sha256)
d=$(mktemp -d work/coin.XXXXXX)
bash "$p/build.sh" "$d"
python3 -B "$p/coin.py" "$d" >"$d/offline.log"
cmp "$p/offline.log" "$d/offline.log"
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used coin.py with --write. Registration uses census.py
with --register followed by make catalogue.
