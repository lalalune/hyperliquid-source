# RE-002 #11389 · serde_json pretty writers over L1Map<H128, u64> and L1Map<u64, NaiveDateTime> iterators

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Owner: `crate:serde_json` (generic
`Serializer::collect_seq` bodies); registered as component `foundation`, dependency `vendored-crates`, like the other serde_json
`collect_seq` packets.

**Question.** Which sources give the `Serializer::collect_seq` bodies at `0x254c380` (1,950 B, shape `a88367bc6a`) and
`0x255f3d0` (1,986 B, shape `fb6bbd143e`)? Each shape has one function in #115.

**Result.** Both match one rustc 1.95.0 build with serde_json 1.0.154, chrono 0.4.38 (`serde` feature) and `PrettyFormatter`:
`collect_seq(L1Map<H128B, u64>::iter())` at `0x254c380` and `collect_seq(L1Map<u64, chrono::NaiveDateTime>::iter())` at
`0x255f3d0`. 2 functions, 3,936 bytes; every byte outside relocation fields is equal (3,719 raw-equal bytes).

## Observations (from the binary)

- Both take the iterator by value (0x48 bytes copied from `rsi`). Tag 2 selects a ring of 0x18-byte pairs; otherwise a B-tree step
  is called (`0x2391040` and `0x238cd60`).
- Each pair is written as a two-item array. The u64 goes through `0x25fba40`, which returns the digits; they are copied in with
  memcpy.
- `0x254c380`: the key at pair + 0 goes to the hex writer `0x2630fd0` with buffer 0x22 and length 0x10, so a 16-byte digest; the
  u64 value is at pair + 0x10.
- `0x255f3d0`: the u64 key is at pair + 0. The value at pair + 8 goes through `collect_str` (`0x2506190`), whose Display
  function `0x26a1370` calls one formatter, writes the character 0x54 (T) and calls a second formatter on the field at +4. That
  is the chrono `NaiveDateTime` serialize: `collect_str(&FormatWrapped { inner: &self })` over its Debug form (date, T, time).

## Build facts (from the harness)

- The harness is the [l1map-str packet](../RE-002-i11389-pretty-l1map-str-p10) harness source. Its `main` has the two pretty L1Map
  users, the three pretty users of that packet, and two compact u64 users (`to_vec(&u64)` and a derived struct of two u64 fields,
  `Two`). The u64 users are a build device, not a claim about the callers in the node: the itoa `write` is `#[inline]`, and it
  stays out of line as at `0x25fba40` only when it has other callers in the unit.

## What is and is not proven

- Proven: code outside relocation fields; 4 panic locations; 11 GOT slots (memcpy and the add and sub overflow panics); 37 call
  targets, 36 of them with equal code: 34 calls to `RawVecInner::reserve` (`0x231e050`) and 2 to the itoa 1.0.11 `<u64>::write`
  (`0x25fba40`). Another window labels `0x25fba40` "Consensus JSON sequence decimal", but its code equals the itoa u64 writer.
  The `collect_str` callee (`0x2506190`, 316 B) has other code in this build (433 B), so only its address is bound. The hex
  writer and the B-tree steps are recorded as `stand-in` (address checked, code not compared). Controls: flipped bits, shifted
  starts and omitted relocations are refused (offline.log).
- Not proven: the key and value types in the node. `H128B` is a 16-byte stand-in for the hex-written key. The u64 may be a
  newtype written the same way. The NaiveDateTime value type follows from the 12-byte layout and the T-separated Debug form, not
  from a name. Exception tables are not compared. No gate changes.

## Replay

```sh
p=research/work-items/RE-002-i11389-pretty-l1map-u64-p10
python3 $p/rebuild.py                         # rechecks the stored record
python3 $p/rebuild.py --build $TMPDIR/rb      # fresh build; must equal the stored record
python3 tools/run_tests.py --only tests/test_json_pretty_l1map_u64_p10_115.py
```

Output: [offline.log](offline.log).
