RE-012-node115-computed-ips-collect
===================================

Status: node 115 FDE 0x5b95f50 (420 B) is relocation-qualified against a rebuilt body: 392 / 392 bytes equal
outside 7 relocation operands (396 raw-equal), two builds agree. It is the std Vec::from_iter of the computed-IP
filter iterator used by the computed-peer-address builder 0x5b2aa70. One new window, component node-runtime,
dependency rust-alloc (upstream generic, not first-party credit). Partial: its callee 0x5ab7c60 (the iterator's
Map::next, 512 B) is NOT matched; the key and value types are stand-ins.

Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (verify.py output in offline.log)
----------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites | Window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x5b95f50 | 420 | 392 / 392 | 7 | 0x5b2aea6 in FDE 0x5b2aa70 (unregistered) | node115-node-runtime-computed-ips-collect-5b95f50 (new) |

- Operands (operands.json, read from the linked #115 bytes and checked by offset, kind and symbol): two direct calls
  to Map::next 0x5ab7c60, RawVecInner::reserve::do_reserve_and_handle 0x5963a10 (registered rust-alloc window),
  _Unwind_Resume (.plt), and GOT slots _rjem_malloc, alloc::raw_vec::handle_error and _rjem_sdallocx.
- Body: first next() into a 25-byte Option<([u8; 20], Ipv4Addr)> (tag at +0), return of an empty Vec on None,
  allocation of 4 * 24 bytes, then the extend loop (next, reserve when full, 24-byte row store).
- Byte controls: each of the 420 linked bytes flipped is rejected (392 as instruction mismatch, 28 as linked operand);
  renaming any of the 7 source symbols is rejected.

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

- 0x5ab7c60 (Map::next): the probe's Map::next (480 B) differs from #115 (512 B) only in the is_private second-octet
  tests: rustc here hoists one shr 8 of the IP above the flag test and compares bytes; #115 repeats the test in each
  arm on the 32-bit word (and 0xff00 / and 0xf000). Tried (exploration, not archived): match (flag, is_private),
  if/else nests in both orders, flag == is_private, guards, by-reference arguments, a separate public_for helper.
  Everything else of the body (prologue, find_map call, flag-first arms, per-arm LazyLock force, table loops, output
  layout) lines up.
- The real key and value types of the iterated map.

Reproduce
---------

    python3 research/work-items/RE-012-node115-computed-ips-collect/verify.py
    python3 research/work-items/RE-012-node115-computed-ips-collect/register.py   (rewrites the shard and pins)
