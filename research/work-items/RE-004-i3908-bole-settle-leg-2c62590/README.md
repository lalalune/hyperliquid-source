# RE-004 (i3908): node 115 bole settle-leg closure 0x2c62590 (partial reconstruction, not byte-identical)

Target: Linux x86-64 node 115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301),
FDE 0x2c62590..0x2c6281a (650 B). Owner table: lead component:assets (rule callers-first-party, one
calling function; the two call sites are at 0x2c6238a and 0x2c62399, offline.log).

**Status: partial.** No window is registered. The rebuild in harness/ is 651 B against 650 B, with the
same frame (0x2c8), the same instruction count (138), 135 of 138 normalised instructions matched
order-independently and 121 aligned in sequence (offline.log). The open differences are register
allocation and scheduling in the entry block, and one stack slot (the request sits at rsp+0x28 in the
rebuild and rsp+0x20 in the node; the returned amount at rsp+0x8 against rsp+0).

## Observed (node 115 disassembly)

* Closure body, fn(env, op) -> u64. The two call sites pass op 3 and op 0 in esi (offline.log); the
  op payload store is absent, consistent with only fieldless variants reaching it.
* Env: +0 state, +8 user (20 bytes), +0x10 token (u64), +0x18 a bool, +0x20 the caller bole slot
  (0x38 bytes; tag 0x8000000000000001 at +0 means borrowed, pointer at +8), +0x28 the reserve map.
* Request built at rsp+0x20 and passed by pointer to the direct callee 0x2762570 together with
  state+0x670: +0 a None (tag 0), +0x10 op, +0x20 state+0x80, +0x28 reserve map, +0x30 token,
  +0x38 the bole (borrowed pointer or the slot itself), +0x40 12 bytes from state+0x60, +0x4c the
  user, +0x60 (b * 2) ^ 2, +0x61 b ^ 3.
* Result at rsp+0x100: tag 3 returns 0; 0xe0 bytes after the tag are copied into the request slot;
  tag 2 returns 0; otherwise the u64 at +0x108 is returned, the old bole is dropped (a VecDeque of
  40-byte rows freed, or the tree drained through 0x2444fa0) and replaced by the 0x38 bytes at +0xb0,
  and the 0xb0-byte reserve (tag and 0xa8 bytes) is passed to 0x2dc3900 with the map and the token.

## Inferred (not proven)

Names and roles are placeholders: the callee 0x2762570 is treated as a quote returning
Option<Quoted>, the 12 bytes as a time value of alignment 4, 0x2dc3900 as L1Map::insert. Callee
bodies are opaque stand-ins.

## Source shapes that changed the bytes

These were found in scratch builds; only the final state is recorded in offline.log, so treat this list
as working notes, not as evidence.

* move closure with the state mentioned first: the env holds the six references in the node order.
* Req passed by value (an indirect argument): the request slot is dead after the call, so the payload
  copy reuses it and the frame becomes 0x2c8.
* Two-step unwrap (let Some(quoted) = .. else; let Quoted::Applied(q) = quoted else) gives the tag 3
  test before the copy and the tag 2 test after it.
* quote as pub(crate) gives a direct call (pub gave a GOT call).
* A second consumer of the positions tree (drain) makes the tree drop inline as in the node.

## Reproduce

    python3 research/work-items/RE-004-i3908-bole-settle-leg-2c62590/compare.py --build

Needs rustc 1.95.0, the vendored crates under src/ named in harness/Cargo.toml and git lfs pull for
the node binary. Harness source is clean-room Rust under MIT.
