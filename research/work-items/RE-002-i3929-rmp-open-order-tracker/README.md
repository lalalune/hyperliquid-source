# RE-002 i3929: rmp-serde collect_seq of the open order tracker (user_to_data) and UserData::serialize

Issue 3929 (module issue 11389), node 115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
Toolchain rustc 1.95.0, node release profile (lto = "thin", opt-level 3, overflow-checks, default codegen units).
Static analysis only. The captured node was not executed.

## Question

The 1,254-byte shape 0x22137b0 (copy 0x4145130) is called once, by the OpenOrderTracker struct serializer 0x2d172c0
(already registered by RE-006-i3915-tracker-writers) for its one field `user_to_data` (12-byte name at 0x616a4c).
What map and value type does it serialize, and can the value serializer it calls (0x2d16ca0) be rebuilt?

## Observations from the target (disassembly)

- 0x22137b0 is `<&mut rmp_serde::Serializer<&mut Vec<u8>, C>>::collect_seq` over `&IndexMap` (it reads the entries
  pointer and length from the map, `[rdx + 8]` and `[rdx + 0x10]`), 112-byte buckets: value at +0, hash at +0x50,
  20-byte address key at +0x58. The key goes to the shared address element writer 0x2297f40, the value to 0x2d16ca0,
  the unknown-length path to the tuple serializer 0x2287370.
- 0x2d16ca0 (334 bytes) writes a map or array of up to two fields, each skipped when empty: `e` (a u64 at +0x48,
  skipped when zero, written with write_uint) and then `a` (an IndexMap at +0, skipped when its length is zero, written
  by the 1,254-byte collect_seq 0x22229b0). The field names are one byte each, at 0x6168cb and 0x6168d1. So in node
  115 the struct declares `e` before `a`. The JSON reader stand-in in RE-001-node115-state-json-readers
  (`UserData { a, e }`) has them the other way round; that order does not change a reader, but it changes this writer.
- 0x2d16740 (501 bytes, copies 0x4484fc0 and 0x517e0a0) is the same struct written through the owned `Vec<u8>`
  writer; 0x4484e70 and 0x517df50 are copies of 0x2d16ca0 in the other two serializer regions.
- 0x22229b0 (`a`, 72-byte buckets, value at +0, 8-byte key at +0x40) writes the value with 0x2d164f0, the PerpData
  writer (fields n, s, P, p, l), and the key with the by-reference tuple element writer 0x22985f0.

## Harness (`harness/`, RE-002-i3929-rmp-cloid-pair-seq plus `s11::c2` and the crate `s12`)

`s11::c2` holds `OpenOrderTracker { user_to_data: Sq<Address, UserData> }`,
`UserData { e: Ntl (skip if default), a: Sq<u64, PerpData> (skip if empty) }` and a PerpData stand-in with the
target layout (`p` is a `NonZeroU64` newtype, which puts it, and the value, at offset 0 as in node 115). `Sq` is an
IndexMap newtype serialized through `indexmap::map::serde_seq::serialize` (by reference). OpenOrderTracker is
serialized with `to_vec_named` and with an owned `Serializer::new(Vec::new())`; `c2::Extra` (Option<UserData>,
Option<PerpData>) gives UserData::serialize and PerpData::serialize a second caller so they stay out of line, as in
node 115. That is a build device, not a claim about the node. Perp, PerpData, Ntl and the rest are stand-ins of equal
layout; only the `e`/`a` field names, their order and the skip tests are read from the target.

`s12` repeats `c2` with `vals::k::K8` as the key of `a` and adds `Extra.x1: Sq<K8, u64>`, `x2: Sq<K8, Address>` and
`x3: Sq<u64, K8>`. It is a separate crate so that the codegen-unit split of `s11` stays as it is. Its
`collect_seq` over `&IndexMap<K8, u64>` (24-byte buckets, key and value through the by-value element writer 0x2293c30)
gives 0x2217a10 and its copy 0x417fd60. Both have no direct caller in node 115, so their real key and value types are
not known; K8 and u64 are layout stand-ins. 0x2263f50 has the same length and calls two different address writers
(0x2297dd0, 0x2297f40) where 0x2217a10 calls 0x2293c30 twice; `verify.py` does not accept it.

## Result (`offline.log`)

`verify.py --build` compares every compiled function of a published crate (rmp-serde, serde_core) and the
first-party `UserData::serialize` with each node 115 function that has no window yet, or only an automatic copy
entry: whole FDE extent equal outside relocations, at least 128 fixed bytes, every relocation consistent with the
compiled symbol, one node address per compiled symbol.

| bytes | copies | starts | compiled function | component |
|---|---|---|---|---|
| 1,254 | 2 | 0x22137b0 0x4145130 | `collect_seq` over `&IndexMap<Address, UserData>`, `&mut Vec<u8>` writer | foundation, dependency vendored-crates |
| 334 | 3 | 0x2d16ca0 0x4484e70 0x517df50 | `UserData::serialize`, `&mut Vec<u8>` writer | orderbook |
| 501 | 3 | 0x2d16740 0x4484fc0 0x517e0a0 | `UserData::serialize`, owned `Vec<u8>` writer | orderbook |
| 1,270 | 2 | 0x2217a10 0x417fd60 | `collect_seq` over `&IndexMap<K8, u64>` (stand-ins), `&mut Vec<u8>` writer | foundation, dependency vendored-crates |

The byte counts, the reproduction in a second build and below another root, the one-unit control and the
registration are in `offline.log`.

## Not solved (exploratory builds, not part of the log)

- 0x22229b0 and its copy 0x413e2a0 (`a`: IndexMap<Perp, PerpData>): with a `u64` key our build differs in one place:
  it loads the key and passes it by value to the tuple element writer, where node 115 passes a pointer to 0x22985f0.
  A local `Perp(u64)` newtype inlines the element writer (857 bytes); `vals::k::K8` (the newtype that gives 0x22985f0
  in RE-002-i3929-indexmap-serde-seq) in `s11` changes the codegen-unit split so that the 1,254-byte forms above no
  longer appear; in `s12` the K8 element writer is inlined again. Next: the codegen-unit simulator.
- PerpData::serialize 0x2d164f0 (592 bytes) does not match in this harness.
