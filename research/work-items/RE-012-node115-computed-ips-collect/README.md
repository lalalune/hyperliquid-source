RE-012-node115-computed-ips-collect
===================================

Status: node 115 FDEs 0x5b95f50 (420 B, Vec::from_iter) and 0x5ab7c60 (512 B, its Map::next) are
relocation-qualified against one rebuilt cdylib: 392 / 392 and 436 / 436 bytes equal outside 7 and 19 relocation
operands, two builds agree. They are the std collect of the computed-IP filter iterator used by the computed-peer-address
builder 0x5b2aa70 and the iterator's next. Two windows, component node-runtime, dependencies rust-alloc and rust-core
(upstream generics, not first-party credit; the Map::next body is mostly the inlined node-runtime translate). Partial
in what it says about the node source: the key and value types are stand-ins, and the translate shape is a build
device that reproduces the bytes, not a recovered source file.

Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (verify.py output in offline.log)
----------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites | Window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x5b95f50 | 420 | 392 / 392 | 7 | 0x5b2aea6 in FDE 0x5b2aa70 (unregistered) | node115-node-runtime-computed-ips-collect-5b95f50 |
| 0x5ab7c60 | 512 | 436 / 436 | 19 | 0x5b95f6c, 0x5b96044 in from_iter 0x5b95f50 | node115-node-runtime-computed-ips-next-5ab7c60 (new) |

- Operands (operands.json, read from the linked #115 bytes and checked by offset, kind and symbol): two direct calls
  to Map::next 0x5ab7c60, RawVecInner::reserve::do_reserve_and_handle 0x5963a10 (registered rust-alloc window),
  _Unwind_Resume (.plt), and GOT slots _rjem_malloc, alloc::raw_vec::handle_error and _rjem_sdallocx.
- Body: first next() into a 25-byte Option<([u8; 20], Ipv4Addr)> (tag at +0), return of an empty Vec on None,
  allocation of 4 * 24 bytes, then the extend loop (next, reserve when full, 24-byte row store).
- Map::next operands: the direct call to the out-of-line find_map 0x543f480 (registered window
  node115-i3919-member-find-map-543f480), 14 rip-relative accesses to the LazyLock pair table at 0x64fdf90 (state
  word +0x18, length +0x10, pointer +0x08, the lock itself; each symbol base checked to be 0x64fdf90), two
  .data.rel.ro init vtable/Location pairs (0x64bca30, 0x64bc900) and two GOT calls of std Once::call (slot 0x64df9f0
  = 0x5c87d50), each pair once per direction.
- Byte controls: each of the 420 (collect) and 512 (next) linked bytes flipped is rejected (392 / 436 as instruction
  mismatch, 28 / 76 as linked operand); renaming any of the 7 / 19 source symbols is rejected.

Inferences
----------

- Owner: the only caller 0x5b2aa70 is the computed-peer-address builder that src/node-runtime/src/peer_sync/ips.rs
  models (owners.tsv: node-runtime). The from_iter is upstream alloc code instantiated there, hence the dependency tag.
- 0x5ab7c60 is Map::next of filter_map(|(_, v)| set.contains(&v.user).then_some(v)).map(|v| (v.user, translate(v.ip,
  *local_main))). translate is the private/public table lookup of ips.rs (PeerRules::translate) on the LazyLock
  table of RE-012-i3919-node-runtime-private-ip-table. The owner table entry "sysroot:std (Locations)" for 0x5ab7c60
  comes only from the inlined Once::call_once_force Location (library/std/src/sync/once.rs:219); by caller it is
  node-runtime.

Build devices (not claims about the node)
-----------------------------------------

probe/ is the RE-010-i3919-member-find-map cdylib (Rust 1.95.0, opt-level 3, ThinLTO, 16 codegen units, overflow
checks off) plus the LazyLock table, translate and the collect:

- Fm is std's FilterMap with Iterator::find_map behind a never-inlined wrapper fm. In #115 the find_map instance
  (0x543f480) stays out of line; in every plain build tried (16 units, 1 unit, overflow checks on) LLVM inlined it.
- translate is #[inline]: without it the function stays out of line and Map::next is inlined into from_iter.

Unknowns
--------

- Why the earlier probe missed 0x5ab7c60 (exploration builds, not archived): with std Ipv4Addr::is_private
  (guard b >= 16 && b <= 31) and one translate holding both directions, rustc hoists one shr 8 of the IP above the
  flag test and compares bytes (480 B). Writing the test as matches!(octets, [10, ..] | [192, 168, ..] |
  [172, 16..=31, ..]) moves the 172.16/12 arm to the word mask form (and 0xf000) and gives 512 B, but 192.168 still
  shares the hoisted shr while both directions sit in one function. Splitting the directions into two inline helpers
  (to_priv: not private then table scan by public; to_pub: private then scan by private) removes the hoist. Of the six
  orders of the three patterns, three (10 | 192.168 | 172, 192.168 | 10 | 172, 192.168 | 172 | 10) give zero
  instruction differences; the probe uses the first. Inference only: the node's private test is likely not
  std::net::Ipv4Addr::is_private verbatim, or it is reached through per-direction helpers.
- The real key and value types of the iterated map.

Reproduce
---------

    python3 research/work-items/RE-012-node115-computed-ips-collect/verify.py
    python3 research/work-items/RE-012-node115-computed-ips-collect/register.py   (rewrites the shard and pins)
