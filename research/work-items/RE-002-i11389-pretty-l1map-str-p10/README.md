# RE-002 #11389 · serde_json pretty writer over an L1Map<String, H160> iterator

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Owner: `crate:serde_json` (generic
`Serializer::collect_seq` body); registered as component `foundation`, dependency `vendored-crates`, like the other serde_json
`collect_seq` packets.

**Question.** Which source gives the 2,066-byte `Serializer::collect_seq` at `0x2584550` (shape `72b4da`)?

**Result.** It matches a rustc 1.95.0 build of `collect_seq(L1Map<String, H160>::iter())` with serde_json 1.0.154 and
`PrettyFormatter`, from a small harness (below). 1 function, 2,066 bytes; every byte outside relocation fields is equal
(1,948 raw-equal bytes).

## Observations (from the binary)

- The iterator arrives by value: 0x48 bytes copied from `rsi`; tag 2 selects a ring of 0x30-byte pairs (length from the two
  slice halves, divided by 0x30), otherwise a B-tree step is called (`0x2387900`, registered as `btree_map::Iter::next`).
- Each pair is written as a two-item array: the key as a JSON string (pointer +8, length +0x10 of the pair, so a `String`),
  with the quotes written inline around a call to `format_escaped_str_contents` (`0x25bf330`); then the value at pair + 0x18
  through the hex writer `0x2630fd0` with length 0x14 and buffer 0x2a, so a 20-byte digest.

## Build facts (from the harness)

- The harness is the [rows4 packet](../RE-002-i11389-pretty-rows4-p10) harness source with `main` reduced to three pretty users:
  `L1Map<String, H160>`, a `Stamp` (written with `collect_str`) and an `H256`.
- Trial builds (not recorded here): with the full harness, the String key goes through an out-of-line
  `Compound::serialize_element` (1,915 B); with only the L1Map user, `format_escaped_str_contents` is inlined into a 710-B
  `format_escaped_str` that stays a call (1,922 B); adding the `collect_str` user keeps the contents writer out of line and
  inlines `format_escaped_str` (2,050 B); the `H256` user keeps the lengths of `serialize_raw` runtime arguments (2,066 B).
  Adding `L1Map<String, String>` to the same harness turns the key write back into a call. These users are build devices,
  not claims about the callers in the node.

## What is and is not proven

- Proven: code outside relocation fields; 2 panic locations; 7 GOT slots; 19 call targets with equal code, including
  `format_escaped_str_contents` (`0x25bf330`) and `RawVecInner::reserve`. The hex writer and the B-tree step are
  recorded as `stand-in` (address checked, code not compared). Controls: flipped bits, shifted starts and omitted
  relocations are refused (offline.log).
- Not proven: the key and value types in the node. `String` follows from the layout and the string writer; `H160` is a
  20-byte stand-in. Exception tables are not compared. No gate changes.

## Replay

```sh
p=research/work-items/RE-002-i11389-pretty-l1map-str-p10
python3 $p/rebuild.py                         # rechecks the stored record
python3 $p/rebuild.py --build $TMPDIR/rb      # fresh build; must equal the stored record
python3 tools/run_tests.py --only tests/test_json_pretty_l1map_str_p10_115.py
```

Output: [offline.log](offline.log).
