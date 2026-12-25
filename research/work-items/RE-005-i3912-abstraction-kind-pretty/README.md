# RE-005 #3912 · Pretty JSON of AbstractionKind and of the L1Map that holds sets of it, all three copies

- Components: exchange (enum writer), foundation with `dependency: vendored-crates` (serde_json's `collect_seq`)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Static comparison only. No captured code was executed. No gate change.

Which source gives the enum writer 0x4d94790 and its only caller 0x5024f00, and what are their copies in the other crates?

## Result

Six complete .text FDEs, 19,081 bytes. All 17,729 bytes outside 338 four-byte relocation fields agree (17,865 raw), and so do CIE and CFI.
None has an LSDA. `offline.log` has the digests, call sites and callees.

| Build feature | Enum writer | Bytes | L1Map writer | Bytes | Called by (registered elsewhere) |
| --- | --- | ---: | --- | ---: | --- |
| `perp-apart` | `0x4d94790` | 3572 | `0x5024f00` | 2820 | `0x50a1410` |
| `others-apart` | `0x2416ea0` | 3652 | `0x25853e0` | 2820 | `0x2593300` |
| `pretty-only` | `0x3c2a670` | 3397 | `0x461fc60` | 2820 | `0x46606f0` |

## Observations

- Enum: `<AbstractionKind as Serialize>::serialize` for serde_json's `PrettyFormatter` over `&mut Vec<u8>`. The tag is a u64 at 0, the payload a
  u64 at 8. In jump table order: `Perp`, `Spot`, `Token`, `Pdi` (one-entry objects with a decimal value), then the strings
  `ActivateDexAbstraction`, `ActivateUnifiedAccount`, `AllBoleTokens`.
- Map: `Serializer::collect_seq` over `(key, set)` rows, each written as a two-element array: the key as 0x hex of 20 bytes, the set as an array of
  kinds. The iterator has two states, a ring of 48-byte rows (tag 2) or a B-tree. The length offsets in the two B-tree `next` functions
  (0x1ee and 0xba) give 20-byte keys with 24-byte values and 16-byte set elements. `check.py` recomputes both.
- The three enum copies differ only in how the four integers are written. `0x4d94790` uses another copy of itoa's u64 routine for `Perp`
  than for the rest. `0x2416ea0` uses four different copies. `0x3c2a670` calls `serialize_u64` for `Perp`, `Spot` and `Pdi`, and itoa for `Token`.

## Source

`harness/src/main.rs`: a derived enum with derived `usize` newtypes, and the L1Map model and hex writer of
[RE-002-node115-json-l1map-pair-seq](../RE-002-node115-json-l1map-pair-seq/). serde 1.0.229, serde_json 1.0.154, itoa 1.0.11, rustc 1.95.0, ThinLTO,
16 codegen units, `import-instr-limit=60`.

What decided the match, all of it about where code sits rather than what it does:

- A newtype in a module of its own is loaded late and written through that module's copy of the integer routine. One feature per target copy
  sets which newtypes are apart. That module also needs a compact writer for itoa to stay separate from `serialize_u64`.
- Import limit 60. In scratch builds, 100 inlined the `next` of the set (3250 bytes), and with 55 or less neither body matched.
- `tree_next` is `inline(never)`, as in the packet above. Without it the row iterator is inlined (3266 bytes).
- `Shown` (a value written through Display) and `A32` (a 32-byte hex value) are extra callers. They keep the escape routine and `serialize_raw`
  with its length arguments out of line.

These are build devices. They do not show how the node's crates are divided or which flags it used.

## Unknowns

- The four payload newtypes are derived or an equivalent. Their names, and `AbstractionKind`, come from earlier packets, not from these bytes.
  Integer widths are open too: eight mixes of `u64` and `usize` were tried. All gave the first two enum bodies. `0x3c2a670` agreed with `usize` for
  `Perp` and for `Spot` or `Pdi` (or both), and in the other four mixes two argument registers were swapped in some calls.
- The key is some 20-byte type; which one is not visible here.
- 21 of 30 callees agree outside their fields in the same builds. The other nine are `serialize_raw` and the two B-tree `next` functions of each
  copy; `offline.log` has the sizes. No credit is taken for callees.

## Controls

`check.py` changes each byte (outside the fields it must fail, inside it must not), drops a field and shifts the extent. The test also swaps two jump
table entries, changes a name and changes the CFI. All must fail.

## Reproduce

Python 3.12, pyelftools, cargo and rustc 1.95.0, offline, from the repository root:

```sh
p=research/work-items/RE-005-i3912-abstraction-kind-pretty
python3 -B "$p/check.py" --build work/kinds | diff "$p/offline.log" -
python3 tools/run_tests.py --only tests/test_abstraction_kind_pretty_115.py
```

Cargo derives crate hashes, and rustc the merging of small codegen units, from absolute paths. Two builds with different target directories
agree; a checkout in another directory has not been tried.
