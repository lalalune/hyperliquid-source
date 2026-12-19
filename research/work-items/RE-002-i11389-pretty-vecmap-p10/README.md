# RE-002 #11389 · serde_json pretty writers over a vector map of (value, key) rows

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Owner: `crate:serde_json` (owners table, rule
`library-location`); registered as component `foundation`, dependency `vendored-crates`, like the other serde_json
`collect_seq` packets.

**Question.** Which source gives the 652-byte `Serializer::collect_seq` at `0x2548c20` (copy `0x50283f0`) and the
1,653-byte one at `0x255d390` (copy `0x5017c20`)?

**Result.** All four match a rustc 1.95.0 build with serde_json 1.0.152 and `PrettyFormatter`. 4 functions, 4,610 bytes,
two compiled bodies; every byte outside relocation fields is equal (4,339 raw-equal bytes).

- 652 B: `collect_seq(&VecMap)`, where `VecMap<K, X>` is a `Vec<(X, K)>` whose own iterator yields `(&K, &X)`.
- 1,653 B: `collect_seq(&RowsC)`, where `RowsC<K, X>` is a `Vec` of `#[repr(C)]` rows `(u64, X, K)` (96 bytes with
  `X` = 64 bytes, `K` = H160) and an iterator yielding `(&row.2, &row.1)`. Here the pair writer is inlined: the key goes
  straight to `serialize_raw` (`0x2630fd0`) and the value to an out-of-line writer (`0x2413f00`).

| Target | Length | Pair writer it calls |
| --- | ---: | --- |
| `0x2548c20` | 652 | `0x2608420` |
| `0x50283f0` | 652 | `0x510dea0` |
| `0x255d390` | 1,653 | inlined; value writer `0x2413f00` |
| `0x5017c20` | 1,653 | inlined; value writer `0x54a94c0` |

## Observations (from the binary)

- Rows are 0x38 bytes. The loop passes `rsi = row + 0x20` and `rdx = row` to an out-of-line
  `Compound<W, PrettyFormatter>::serialize_element` (1,104 bytes). That writer hex-encodes 20 bytes from `rsi`
  (`serialize_raw` at `0x2630fd0` with length 0x14, buffer 0x2a) and writes the value from `rdx` through `0x2607ca0`.
  So the key is a 20-byte digest stored after a 32-byte value.
- The same pair writer `0x2608420` is called by the L1Map pair writer `0x2558880`
  ([RE-002-node115-pretty-pair-writers](../RE-002-node115-pretty-pair-writers/README.md)), so the node has at least two
  containers of the same (key, value) types.

## Build facts (from the harness)

- A tuple `(H160, V)` places the key first (value at +0x18) even when the value has a niche. The target layout comes from
  rows declared as `(V, H160)`.
- The pair writer stays out of line only when the L1Map writers of the same element type are in the build too: the harness is
  the [pretty-pair-writers](../RE-002-node115-pretty-pair-writers/harness) harness with codegen-units 8, a `vm` module and
  `P<N>` values added. In a trial build without the L1Map users of `P<N>` it was inlined (that build is not recorded here).

## What is and is not proven

- Proven: code outside relocation fields; 6 panic locations (serde_json `src/ser.rs` line and column; the node uses its
  `z_vendor` copy); 8 GOT slots; 12 call targets, of which 10 (`reserve` helpers) have equal code. Controls: flipped
  bits, shifted starts and omitted relocations are refused (offline.log).
- 1,653-byte body: 2 calls per function are recorded as `stand-in` (`serialize_raw` and the value writer); their
  addresses are checked, their code is not compared. `U<8>` (64 bytes, no niche) is a layout stand-in for the value and
  the leading `u64` word of each row is not serialized; its meaning is unknown.
- Not proven: the key and value types. `H160` and `P<3>` are layout stand-ins (20-byte key, 32-byte value);
  `V<4>` gives the same body. The harness pair writer has other code than `0x2608420`/`0x510dea0` (recorded as
  `same_code: false`), because its value writer is a stand-in. Exception tables are not compared. No gate changes.

## Replay

```sh
p=research/work-items/RE-002-i11389-pretty-vecmap-p10
python3 $p/rebuild.py                       # rechecks the stored record
python3 $p/rebuild.py --build $TMPDIR/vb     # fresh build; must equal the stored record
python3 tools/run_tests.py --only tests/test_json_pretty_vecmap_p10_115.py
```

Output: [offline.log](offline.log).
