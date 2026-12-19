# RE-002 #11389 · serde_json pretty writer over rows of (digest, word, u64 key)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Owner: `crate:serde_json` (generic
`Serializer::collect_seq` body); registered as component `foundation`, dependency `vendored-crates`, like the other serde_json
`collect_seq` packets.

**Question.** Which source gives the 1,749-byte `Serializer::collect_seq` at `0x2547600` and its copy at `0x5042110`?

**Result.** Both match a rustc 1.95.0 build of `collect_seq(&Rows4<X2, H128B>)` with serde_json 1.0.154 (the vendored copy the
[i3929 collect_seq harness](../RE-002-i3929-json-collect-seq-p10/harness) uses) and `PrettyFormatter`. 2 functions, 3,498 bytes,
one compiled body; every byte outside relocation fields is equal (3,325 raw-equal bytes).

| Target | Length | u64 writer (itoa) | hex writer |
| --- | ---: | --- | --- |
| `0x2547600` | 1,749 | `0x243c060` | `0x2630fd0` |
| `0x5042110` | 1,749 | `0x595a3b0` | `0x4e1c140` |

## Observations (from the binary)

- Rows are 0x20 bytes (`shl r12,5`). Each element is a two-item array: first the key, read as a u64 from `row + 0x18` and
  written through itoa's u64 `write` directly (the `serialize_u64` body is inlined), then the value, passed as
  `rdx = row` with length 0x10 and buffer 0x22 to the hex writer. So a 16-byte digest at +0 and a u64 key at +0x18; the
  word at +0x10 is not read.

## Build facts (from the harness)

- The harness is the i3929 collect_seq harness unchanged, plus `Rows4<K, V>`: a `Vec` of `#[repr(C)] R4<K, V>(V, u64, K)`
  whose own iterator yields `(&row.2, &row.0)`, with `K = json_seq_ext::X2` (a derived u64 newtype from another crate) and
  `V = H128B([u8; 16])` written by the harness `serialize_raw`.
- Trial builds (not recorded here): with a plain tuple row `(u64, K, V)` rustc puts the key at +8 and the digest at +0x10
  (1,765 B); with a `u64` key instead of `X2` the u64 writer is not inlined (1,805 B); a small harness with only this user
  inlines the itoa writer too (2,103 B).

## What is and is not proven

- Proven: code outside relocation fields; 4 panic locations; 6 GOT slots; 36 call targets with equal code, including
  itoa's u64 `write` (`0x243c060`, `0x595a3b0`). The hex writer call is recorded as `stand-in` (address checked, code not
  compared). Controls: flipped bits, shifted starts and omitted relocations are refused (offline.log).
- Not proven: the key and value types. `X2` and `H128B` are layout stand-ins (u64 newtype, 16-byte digest), and the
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
