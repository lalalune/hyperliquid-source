# RE-005 #3912 · Tagged map variants of the governance vote and the open-interest caps, JSON compact and indented

Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.

Question: which source gives the twelve open functions between 0x2614af0 and 0x262a117 that write one map variant of an internally
tagged action?

## Result

12 complete functions, 10,719 bytes, 9,955 raw-equal, from 8 compiled bodies. Every byte outside a relocation field is equal.
Each is `serde::__private::ser::TaggedSerializer::serialize_newtype_variant` with a map payload.

| FDE start | Bytes | JSON | Payload | Map writer called |
|---|---:|---|---|---|
| 0x2614af0 | 743 | compact | `L1Map<String, u64>` | 0x2554310 |
| 0x2617530 | 743 | compact | `L1Map<String, u8>` | 0x2555ea0 |
| 0x2627ad0 | 743 | compact | `L1Map<u64, bool>` | 0x2578790 |
| 0x2629e30 | 743 | compact | `L1Map<String, bool>` | 0x2534860 |
| 0x2628110 | 757 | compact | `L1Map<String, Option<String>>` | 0x2587d90 |
| 0x261eef0 | 748 | compact | `L1Map<String, Option<u64>>` | 0x2540be0 |
| 0x26196b0 | 1,035 | indented | `L1Map<String, u64>` | 0x257abe0 |
| 0x26230c0 | 1,035 | indented | `L1Map<String, u8>` | 0x2576880 |
| 0x2618460 | 1,035 | indented | `L1Map<u64, bool>` | 0x25835f0 |
| 0x2622cb0 | 1,035 | indented | `L1Map<String, bool>` | 0x252a120 |
| 0x2615ef0 | 1,051 | indented | `L1Map<String, Option<String>>` | 0x255bd40 |
| 0x261d540 | 1,051 | indented | `L1Map<String, Option<u64>>` | 0x253e360 |

## Observations

- Callers (one direct call each): the ten vote ones from the compact and indented `VoteGlobalAction` serializers 0x28f6cb0 and
  0x28f3eb0, 0x261eef0 and 0x261d540 from the `Hip3DeployAction` serializers 0x28c25c0 and 0x28c34d0.
- The payload is a 32-byte map: a ring (its capacity word is the discriminant) or a B-tree. The function builds the iterator (tag 2 for the
  ring, both halves of the ring as pointer pairs) and passes it to the map writer. The element sizes are 16, 32, 40 and 48 bytes.

## Source shape (observations on the rebuild)

- `L1Map::serialize` must be `#[inline]`, and its iterator a struct around one two-armed value. With a plain two-variant iterator enum
  each arm stores the whole iterator (759 bytes against 743).
- serde_json's `format_escaped_str_contents` needs a second user (`collect_str`), and the text pair writer
  `SerializeMap::serialize_entry::<str, str>` a user in the other codegen unit. Without them LLVM inlines the first and passes the map writer
  state of the second in registers (648 against 743, 1,122 against 1,035).
- Two codegen units; 3, 4, 5 and 16 inline or split these functions otherwise. `Label`, `Stamp`, `Other` and `grow` in the harness provide those
  users. They are build devices, not claims about the node.

## Limits

- The key and value types rest on the writer that each function calls. Eleven of the twelve are on record with those types in other
  packets (`writers()` in rebuild.py checks it). 0x2576880 is on record without a type; `String, u8` follows from its elimination among the
  five vote maps and the two-digit table it reads. A newtype of the same layout and JSON form gives the same code.
- The map writers of this harness have other code than the target's (the B-tree step is inlined here), as has the 522-byte compact
  pair writer 0x25b5d60. offline.log counts them as `other code`; they are callees, not windows of this packet.
- Exception tables: none of these functions has one. Final placement and whole-ELF identity are open. No gate changes.

## Reproduce

rustc 1.95.0, Python 3.12, c++filt. Static only: nothing compiled or captured is run.

```sh
p=research/work-items/RE-005-i3912-tagged-map-variants
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/rebuild.py                       # replay of the stored record; equals offline.log
python3 -B $p/rebuild.py --build work/tmv      # fresh build; must equal the stored record
python3 tools/run_tests.py --only tests/test_tagged_map_variants_115.py
```

Two builds in different directories gave the same record. Controls: flipped bits, shifted starts and omitted relocations are refused;
a changed callee address is refused by the test.
