# RE-002 #11389 · serde_json pretty writer over an L1Map<String, Option<String>> iterator

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Owner: `crate:serde_json` (generic
`Serializer::collect_seq` body); registered as component `foundation`, dependency `vendored-crates`, like the other serde_json
`collect_seq` packets.

**Question.** Which source gives the 2,104-byte `Serializer::collect_seq` at `0x255bd40` (shape `718a11`)?

**Result.** It matches a rustc 1.95.0 build of `collect_seq(L1Map<String, Option<String>>::iter())` with serde_json 1.0.154
and `PrettyFormatter`, from a small harness (below). 1 function, 2,104 bytes; every byte outside relocation fields is equal
(1,978 raw-equal bytes).

## Observations (from the binary)

- The iterator arrives by value (0x48 bytes copied from `rsi`; tag 2 = ring of 0x30-byte pairs, else the B-tree step
  `0x238b800`). Each pair is a two-item array: the key at pair + 0 through an out-of-line
  `Compound::serialize_element` (`0x26093b0`, 521 B, a String element writer), then the value at pair + 0x18 inline:
  `null` (a 4-byte reserve and store) or a quoted string around `format_escaped_str_contents` (`0x25bf330`).
- `0x255ada0` (shape `7c3497`, 2,104 B) has the same length, the same callees and differs only in register choice in a
  few blocks: a second instance of the same writer. The compiled body here scores 0.992 of its mnemonics; it is not
  registered.

## Build facts (from the harness)

- The harness is the [rows4 packet](../RE-002-i11389-pretty-rows4-p10) harness source with `main` reduced to three pretty users:
  `L1Map<String, Option<String>>`, `L1Map<u32, String>` (a second user of the String element writer, so it stays out of
  line) and a `Stamp` (written with `collect_str`, which keeps `format_escaped_str_contents` out of line).
- Trial builds (not recorded here): `L1Map<String, String>` calls the element writer for both items (1,560 B); a String
  newtype value without the Option gives 2,008 B (no `null` path). Adding the
  [L1Map<String, H160> packet](../RE-002-i11389-pretty-l1map-str-p10) users to this harness keeps the instruction sequence of this body but
  changes that one, so the two packets build separately. The extra users are build devices, not claims about the node.

## What is and is not proven

- Proven: code outside relocation fields; 3 panic locations; 7 GOT slots; 1 constant; 20 call targets with equal code,
  including the String element writer `0x26093b0` and `format_escaped_str_contents` (`0x25bf330`). The B-tree step is
  recorded as `stand-in` (address checked, code not compared). Controls: flipped bits, shifted starts and omitted
  relocations are refused (offline.log).
- Not proven: the key and value types in the node beyond their layout and writers. Exception tables are not compared.
  No gate changes.

## Replay

```sh
p=research/work-items/RE-002-i11389-pretty-l1map-optstr-p10
python3 $p/rebuild.py                         # rechecks the stored record
python3 $p/rebuild.py --build $TMPDIR/rb      # fresh build; must equal the stored record
python3 tools/run_tests.py --only tests/test_json_pretty_l1map_optstr_p10_115.py
```

Output: [offline.log](offline.log).
