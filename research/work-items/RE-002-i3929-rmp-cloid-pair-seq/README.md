# RE-002 i3929: rmp-serde collect_seq over the cloid tracker maps: (16-byte id, u64), (u64, 16-byte id) and (address, tracker) pairs

Issue 3929 (module issue 11389), node 115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
Toolchain rustc 1.95.0, node release profile (lto = "thin", opt-level 3, overflow-checks, default codegen units).
Static analysis only. The captured node was not executed.

## Question

The 1,000-byte shape (0x220d340, 0x2244580, 0x41319c0, 0x41959c0) is `<&mut rmp_serde::Serializer<&mut Vec<u8>, C>>::collect_seq`
over an IndexMap entries vector with 32-byte buckets. 0x2244580 and 0x220d340 are called one after the other by the
struct serializer 0x2763e90 for two fields named `o` and `c` (one-byte names written by `write_str`, strings at 0x5f66c2
and 0x5f679a).

- In 0x220d340 (`c`) the key at bucket +0 goes to the 16-byte hex element writer 0x22979f0 and the `u64` at +0x18 to
  0x2293c30 (passed by value); the unknown-length path calls the tuple serializer 0x228f630, which writes key then value.
- In 0x2244580 (`o`) the order is `u64` then key; its tuple serializer 0x228ef10 writes value then key.
- 0x22979f0 differs from the 20-byte address element writer 0x2297f40 only in stack offsets and the hex sizes
  (`esi = 0x22`, `ecx = 0x10` against `0x2a`, `0x14`): a 16-byte value written as a hex string with a `0x` prefix.
- The key is at bucket +0 and the hash at +0x10, so the key type has 16-byte alignment (with alignment 1 rustc puts it
  last, which is what a plain `B128` key gives).
- 0x228f630 and 0x228ef10 have three more callers each, owned-writer `collect_seq` forms (0x2250c10 and 0x2263180).
- The 1,254-byte shape (0x21fd3a0, copy 0x4139b40) is the `collect_seq` of the struct serializer 0x2763db0 for its one
  field `user_trackers` (13-byte name at 0x5f701c): 160-byte buckets with the tracker value (0x80 bytes) at +0, the hash
  at +0x80 and a 20-byte address key at +0x88. The key goes to the shared address element writer 0x2297f40 and the
  value to the tracker serializer 0x2763e90 (fields `o` at +0 and `c` at +0x38).
- `RE-001-node115-cloid-tracker-writers` and `RE-002-i11389-cloid-tracker-maps` give the map hashers: a zero-sized
  builder for `o` (0x38 bytes) and `RandomState` for `c` and `user_trackers` (0x48 bytes), which gives the 0x80-byte
  tracker and the 160-byte bucket.

## Observations (`offline.log`)

- `harness/s10` is unchanged from `RE-002-i3929-rmp-address-address-seq`. `harness/s11` holds
  `c0::S { user_trackers: Sq<Address, Tr, RandomState> }` and `c0::Tr { o: Sq<u64, Cl, Z>, c: Sq<Cl, u64, RandomState> }`,
  where `Sq` is an `IndexMap` newtype serialized through `indexmap::map::serde_seq`, `Z` a zero-sized
  `BuildHasherDefault` and `Cl` a `serde(transparent)`, `repr(C, align(16))` wrapper of alloy `B128`. `c0::S` is
  serialized with `to_vec_named` and with an owned `Serializer::new(Vec::new())`. `c1::S` holds three address-keyed
  `IxSeq` maps (so the address element writer stays out of line); three `serde(flatten)` structs and two non-byte
  `Vec::reserve` users, as in s10.
- `verify.py --build` compares every compiled function of a published crate (rmp-serde, serde_core) with each node 115
  function that has no window yet, or only an automatic copy entry: whole FDE extent equal outside relocations, at
  least 128 fixed bytes, every relocation consistent with the compiled symbol, one node address per compiled symbol.
- 6 node 115 functions agree, from 3 compiled bodies:

| bytes | copies | starts | compiled function |
|---|---|---|---|
| 1,000 | 2 | 0x2244580 0x41319c0 | `collect_seq` over `&IndexMap<u64, Cl>`, `&mut Vec<u8>` writer |
| 1,000 | 2 | 0x220d340 0x41959c0 | `collect_seq` over `&IndexMap<Cl, u64>`, `&mut Vec<u8>` writer |
| 1,254 | 2 | 0x21fd3a0 0x4139b40 | `collect_seq` over `&IndexMap<Address, Tr>`, `&mut Vec<u8>` writer |

- A second build and a build of the packet copied below another root reproduce 6 of 6 records. The same harness
  built with one codegen unit reproduces 0 of 6.
- `--register` registers 6 new windows (6,508 bytes; 6,117 raw-equal, the rest in relocation fields) in
  `research/byte-windows/dep-vendored-crates-06.json`. `overlaps.py` prints nothing.

## Build notes (exploratory, not part of the log)

- With an alignment-1 key (`B128`) the body is 1,000 bytes but the key sits at bucket +0x10 and the value pointer is
  not promoted. Without the owned-writer use, the tuple serializers are inlined (1,254 bytes). Without the flatten
  structs in s11, the config bytes are loaded before the buffer allocation (1,165 bytes). Without `c1`, the address
  element writer is inlined into the `user_trackers` form (1,063 bytes). Putting `c0` into s10
  instead changes the unit split of s10 and loses the s10 matches.

## Limits

- `Tr`, `Sq` and `Z` are stand-ins for the node tracker and map types; the tracker and parent struct serializers
  compiled here are first-party stand-in code and are not credited by this packet.
- `Cl` is a layout and serialization class (16 bytes, alignment 16, written as a 16-byte hex string); the node type is
  probably a client order id held in a u128-aligned type, which is not established. The owned-writer forms of these maps
  compile to 793 bytes here and are not matched by this packet; 0x2250c10 (778 bytes) is already registered by
  RE-002-i3929-rmp-owned-writer, 0x2263180 (761 bytes) has no window from this packet.
- Only code of published crates is credited, under `dependency` vendored-crates.
