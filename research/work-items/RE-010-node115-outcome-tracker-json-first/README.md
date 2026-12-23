# RE-010 #3919: JSON reader of OutcomeTracker, copy 0x1f0e470

- Component: exchange; dependencies: none. Issues: #3919.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `022a7991d8`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (17,294 bytes, 16,023 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x1f0e470` | 17,294 | main | `JSON reader of OutcomeTracker, first band: deserialize_struct with the derived visitor inlined` |

Builds: `main` is `harness/Cargo.toml`, 4 units.

Question: the node has two JSON readers of `OutcomeTracker`. The copy at 0x40de060 was rebuilt by
[RE-009-node115-abci-exchange-misc-json](../RE-009-node115-abci-exchange-misc-json/). The same source gave 17,374 bytes
instead of 17,294 for the copy at 0x1f0e470. What separates them?

The function reads one record from a JSON object or a JSON array (`serde_json` string reader, `deserialize_struct` with the
derived visitor inlined). It has 21 fields; an absent `mdod`, `mnd`, `mao`, `mnao` or `mnaq` becomes 50, 20, 100, 1000 or 1000,
other optional fields become zero, false or empty. A repeated field and a missing `nou`, `nqu`, `mdo`, `utd`, `tto` or `ots`
are errors. Callers: 0x1d70160 (next list element) and the `SpotMeta` reader 0x1e54850.

## Observed in the node

* 0x1f101b8..0x1f1024b, the exit after an error: the iterator of the token set `utd` is built in place and the loop over
  `IntoIter::dying_next` (0x2444c50) is inlined. The template map is dropped by a call to `BTreeMap::drop` (0x247d030) at
  0x1f102d9. In 0x40de060 it is the other way round.
* The drop of the 160-byte buckets of `ots` (0x2328950) has no landing pad in this caller, and the vector drop 0x1da35f0
  is 40 bytes without one. The caller knew that the element drop cannot unwind.

## What made it match

* The by-value consumers of the maps: the token set, the user set and the deployer map have one, the template map has none.
* The record is read in a small crate of its own (`solo` in `harness/b/src/main.rs`), built with 4 codegen units. `Vec::drop`
  is then compiled in the unit that also holds `RawVec::drop`, and is marked as not unwinding before the link. With the
  record in the library crate none of the tried unit counts (1 to 8, 10, 12, 14, 16, 24) gives this. In the small crate 4 units match; 2, 3, 6, 8, 12 and
  16 do not.

These are build devices: extra by-value consumers, a second crate and a unit count, found by comparison. They say nothing
about the node's own callers or crates. The harness is a copy of the MIT
[order harness](../RE-008-fam-a-order-decoders/state/) with the edits of RE-009-node115-abci-exchange-misc-json. Field names come
from the node's texts. Field types and the names of generic arguments are inferred from layout and callees.

## Verifier

`verify.py` is the shared template with one change. The empty hash table (32 bytes at 0x6422a30) is an unnamed constant that the
reader loads in two halves. The template names the place of each load, so the second half looked like another object. Here an
unnamed relocated constant, which has a section of its own, is compared by the start of that section. All seven fields lead to
0x6422a30, and each is still checked against the one bound address.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 59 referenced symbols: 47 equal body; 7 different body; 3 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<core::marker::PhantomData<f64> as serde_core::de::DeserializeSeed>::deserialize::<&mut se` | `0x1e24050` | serde_json 1.0.154: <&mut serde_json::de::Deserializer<R> as serde_core::de::Des (RE-002-node115-json-primitive-visitors-link) | different body: 377 bytes built, 370 in the node |
| `<fam_a_decode::L1Map<fam_a_decode::User, fam_a_decode::oracle_hip3::OutcomeDeployerState> ` | `0x2d95a40` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave3) | different body: 2772 bytes built, 1801 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x1d75420` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<alloc::collections::btree::map::IntoIter<fam_a_decode::Token, alloc::collections::btree::` | `0x2444c50` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | different body: 850 bytes built, 834 in the node |
| `<alloc::collections::btree::map::BTreeMap<fam_a_decode::User, fam_a_decode::oracle_hip3::O` | `0x246ea90` | alloc 1.95.0 _ZN99_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$ (RE-002-node115-sysroot-btree-sort-wave1) | different body: 251 bytes built, 205 in the node |
| `<alloc::collections::vec_deque::VecDeque<(fam_a_decode::User, fam_a_decode::oracle_hip3::O` | `0x24fd440` | VecDeque two-slice drop, stride 104, field at +0 (layout probe, owner unresolved (RE-002-node115-collection-drop-layouts) | different body: 341 bytes built, 262 in the node |
| `<serde_json::read::StrRead as serde_json::read::Read>::parse_str` | `0x5c56b60` | serde_json 1.0.140/1.0.154 (overflow-checks): one of 3 identical bodies, e.g. _Z (RE-002-node115-serde-json-reserve-link) | different body: 1069 bytes built, 619 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`hashbrown-0.15.2/src/raw/mod.rs`, `serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-outcome-tracker-json-first/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-outcome-tracker-json-first/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
