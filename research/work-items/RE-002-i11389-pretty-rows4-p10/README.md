# RE-002 #11389 · serde_json pretty writer over rows of (digest, word, u64 key)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Owner: `crate:serde_json` (generic
`Serializer::collect_seq` body); registered as component `foundation`, dependency `vendored-crates`, like the other serde_json
`collect_seq` packets.

**Question.** Which source gives the 1,749-byte `Serializer::collect_seq` at `0x2547600` and its copy at `0x5042110`, and the
2,461-byte pretty writers at `0x25523e0`, `0x2573ae0` and their copies at `0x504c670`, `0x504f720`?

**Result.** All six match a rustc 1.95.0 build with serde_json 1.0.154 (the vendored copy the
[i3929 collect_seq harness](../RE-002-i3929-json-collect-seq-p10/harness) uses) and `PrettyFormatter`: the first two are
`collect_seq(&Rows4<X2, H128B>)`, the other four `collect_seq(&Rows4<H160, Vec<W<7>>>)` and `collect_seq(&Rows4<H160, Vec<W<8>>>)`.
6 functions, 13,342 bytes, three compiled bodies; every byte outside relocation fields is equal (12,643 raw-equal bytes).
The four 2,461-byte windows were added on 2026-12-19; the first two were registered earlier by this packet.

| Target | Length | u64 writer (itoa) | hex writer |
| --- | ---: | --- | --- |
| `0x2547600` | 1,749 | `0x243c060` | `0x2630fd0` |
| `0x5042110` | 1,749 | `0x595a3b0` | `0x4e1c140` |

| Target | Length | Element writer (stand-in) | hex writer |
| --- | ---: | --- | --- |
| `0x25523e0` | 2,461 | `0x28968d0` (773 B, registered as ExtraAgent serialize) | `0x2630fd0` |
| `0x504c670` | 2,461 | `0x4d6f1c0` (773 B, registered as ExtraAgent serialize) | `0x4e1c140` |
| `0x2573ae0` | 2,461 | `0x274bc70` (836 B, registered as SubAccount serialize) | `0x2630fd0` |
| `0x504f720` | 2,461 | `0x4d6e0f0` (836 B, registered as SubAccount serialize) | `0x4e1c140` |

## Observations (from the binary)

- Rows are 0x20 bytes (`shl r12,5`). Each element is a two-item array: first the key, read as a u64 from `row + 0x18` and
  written through itoa's u64 `write` directly (the `serialize_u64` body is inlined), then the value, passed as
  `rdx = row` with length 0x10 and buffer 0x22 to the hex writer. So a 16-byte digest at +0 and a u64 key at +0x18; the
  word at +0x10 is not read.
- The 2,461-byte writers walk rows of 0x38 bytes (`imul 0x38`). Each row is written as a two-item array: the 20-byte key at
  `row + 0x20` through the hex writer (length 0x14, buffer 0x2a), then a nested array over the Vec at `row + 0` (pointer
  +8, length +0x10) whose elements (0x38 bytes at `0x25523e0`, 0x40 bytes at `0x2573ae0`) each go to one out-of-line
  serializer call. The word at +0x18 is not read. So the same `R4(V, u64, K)` layout with `K` = 20-byte digest and
  `V` = a Vec.

## Build facts (from the harness)

- The harness is the i3929 collect_seq harness unchanged, plus `Rows4<K, V>`: a `Vec` of `#[repr(C)] R4<K, V>(V, u64, K)`
  whose own iterator yields `(&row.2, &row.0)`, with `K = json_seq_ext::X2` (a derived u64 newtype from another crate) and
  `V = H128B([u8; 16])` written by the harness `serialize_raw`.
- The 2,461-byte bodies come from adding `Rows4<H160, Vec<W<7>>>` and `Rows4<H160, Vec<W<8>>>` to the same harness;
  `W<N>` (`[u64; N]`, `#[inline(never)]` serialize) stands in for the 0x38- and 0x40-byte element types, so the element
  writer stays a call and the Vec writer is inlined as in #115. Adding them leaves the 1,749-byte body unchanged.
- Trial builds (not recorded here): with a plain tuple row `(u64, K, V)` rustc puts the key at +8 and the digest at +0x10
  (1,765 B); with a `u64` key instead of `X2` the u64 writer is not inlined (1,805 B); a small harness with only this user
  inlines the itoa writer too (2,103 B).

## What is and is not proven

- Proven: code outside relocation fields; 4 panic locations; 6 GOT slots; 36 call targets with equal code, including
  itoa's u64 `write` (`0x243c060`, `0x595a3b0`). The hex writer and element writer calls are recorded as `stand-in`
  (address checked, code not compared). Controls: flipped bits, shifted starts and omitted relocations are refused (offline.log).
- Not proven: the key and value types. For the 2,461-byte writers the element types are inferred only from the registered
  labels of the called windows (ExtraAgent, SubAccount); the harness uses `W<7>`/`W<8>` stand-ins and no node type. `X2` and `H128B` are layout stand-ins (u64 newtype, 16-byte digest), and the
  meaning of the word at +0x10 is unknown; a repr(C) row is one way to reach that layout. Exception tables are not
  compared. No gate changes.

## Replay

```sh
p=research/work-items/RE-002-i11389-pretty-rows4-p10
python3 $p/rebuild.py                       # rechecks the stored record
python3 $p/rebuild.py --build $TMPDIR/rb     # fresh build; must equal the stored record
python3 tools/run_tests.py --only tests/test_json_pretty_rows4_p10_115.py
```

Output: [offline.log](offline.log).
