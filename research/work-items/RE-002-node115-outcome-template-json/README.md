# RE-002 #11389 #3929: pretty JSON writer of the outcome template table (key `ntt`) and the two text-pair writers it and the action wire use

- Component: action-wire, exchange, foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `e3f8b69968`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (6,548 bytes, 6,103 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x22e7060` | 824 | sides | `<outcome_templates::roots::sides::NameAndDescription as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec` |
| `0x22f8730` | 848 | sides | `<outcome_templates::roots::sides::SideMap<outcome_templates::roots::sides::UnvalidatedString> as serde_core::ser::Serialize>::serialize::<&mut serde_j` |
| `0x25505a0` | 3,963 | table | `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::Serializer>::collect_seq::<outcome_t` |
| `0x25a31a0` | 913 | table | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, outco` |

Builds: `table` is `harness/Cargo.toml`, 4 units, flags `['--cfg=b6', '--cfg=s1', '--cfg=p0', '--cfg=r1']`; `sides` is `harness/Cargo.toml`, 2 units, flags `['--cfg=b1', '--cfg=r0', '--cfg=c1', '--cfg=d0', '--cfg=d1']`.

What the node code shows (observation):

- `0x25a31a0` is a map entry whose value is a record with the single key `ntt`; its value is a small/large map with 152-byte rows. Its only caller is the field adapter `0x282cc80`, called from `0x275b420`.
- `0x25505a0` writes the rows of that map as `[key, record]`. The key is a text (24 bytes). The record (128 bytes) has the keys, in this order, `r`, `n`, `d`, `k`. `n` and `d` are texts at record offsets 0x00 and 0x18, `k` is another small/large map at 0x30 with 32-byte rows (writer `0x2579490`), `r` is an enum at 0x50 whose tag shares the capacity word of a text.
- The enum writes `{"StandaloneOutcome": {"side_names": [..]}}`, `"Question"` or `{"QuestionOutcome": {"parent": ..}}`.
- `0x22f8730` writes the two side names as a sequence of two texts (only caller: `0x25505a0`). `0x22e7060` writes a pair of texts too; its callers are action-wire writers (`0x28ffe40`, `0x29012e0`, `0x2904810`, `0x2908830`).

Inferred: all type and field names that are not key strings (`Template`, `TemplateId`, `SideMap`, `NameAndDescription`, `KeywordHint`), and which type parameter each instance has. Other types with the same layout give the same bytes: `0x22f8730` is compiled here from a side map of a text newtype, while the caller in the other build uses plain texts.

Build devices (not claims about the node): two builds of one crate at 4 and 2 codegen units; the optional parts behind `cfg` names (extra users of the pair writers `b1` `b6` `p0` `c1` `d0` `d1`, a weight in the module of the side map `s1`, the row writer with or without a function between `r0` `r1`); `#[inline(never)]` on `tree_next`, `collect` and `rows`; the wide records and `alloc::vec` users taken over from RE-008-node115-pretty-state-texts, whose map and text types this harness shares; `repr(C)` on the record so that its fields have the observed offsets.

What decided the match: the side map must sit in another codegen unit than the row writer (its result is then tested), the keyword enum in the same one (the result of its map writer is not tested), and thin LTO must be on (the raw-value error is inlined). In `0x22f8730` the pointer and length of each text are loaded before the separator is written, because its element writer is local and LLVM passes the two values instead of the reference; in `0x22e7060` the element writer has a second user outside, so the loads stay late.

Owners: `0x22e7060` is counted for action-wire, because its first-party callers are the action-wire writers named above. `0x22f8730` is counted for exchange, because its only caller chain is `0x25505a0`, `0x25a31a0`, `0x282cc80`, `0x275b420` (the exchange user-limits writer). The owner of each type itself is inferred from these callers.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 18 referenced symbols: 11 equal body; 6 different body; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `outcome_templates::roots::records::collect::<outcome_templates::roots::templates::Template` | `0x25505a0` | <&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::Pre (RE-002-node115-outcome-template-json) | different body: 60 bytes built, 3963 in the node |
| `outcome_templates::roots::records::tree_next::<outcome_templates::roots::templates::Templa` | `0x2389470` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 5 bytes built, 552 in the node |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 127 bytes built, 142 in the node |
| `<outcome_templates::roots::sides::SideMap<alloc::string::String> as serde_core::ser::Seria` | `0x22f8730` | <outcome_templates::roots::sides::SideMap<outcome_templates::roots::sides::Unval (RE-002-node115-outcome-template-json) | different body: 1088 bytes built, 848 in the node |
| `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatt` | `0x2579490` | serde_json 1.0.154 PrettyFormatter collect_seq monomorph; element types are layo (RE-002-i3929-json-collect-seq-p10) | different body: 2166 bytes built, 1544 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x262d130` | serde_json 1.0.154: <serde_json::ser::Compound<W,F> as serde_core::ser::Serializ (RE-002-node115-json-variant-ends-link) | different body: 633 bytes built, 631 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/ser.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-outcome-template-json/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-outcome-template-json/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
