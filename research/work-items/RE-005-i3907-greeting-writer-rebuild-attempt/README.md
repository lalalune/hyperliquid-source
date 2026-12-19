# RE-005 #3907: rebuild attempt of the #115 TcpGreeting writer 0x2cd8270 (negative result)

- Component ID: `serialization` (issue #3907, audit #3929). No window registered, no gate change.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, FDE `0x2cd8270..0x2cd8368` (248 bytes).
  The binary is read as data and never executed.
- Reference commit: origin/main `8f8c1dcafa`.
- Why: identity is the gate of #3907 still open, and `0x2cd8270` is the one function the issue lists as unmatched
  that has no registered window (the other listed encoders `0x2cd6de0`, `0x5820410`, `0x2a01300` and `0x5b3e0b0`
  have windows from RE-005-node115-serialization-vec-writer-twins). The attempt was time-boxed to 60 minutes.

## Observations

- `0x2cd8270` has one direct caller, `0x232ba08` in the owned greeting wrapper `0x232b9b0`
  ([RE-001-i11360-w15n7-greeting-owned-wrapper](../RE-001-i11360-w15n7-greeting-owned-wrapper/README.md)).
  It takes `(out, &&TcpGreeting, &mut encoder)`, reads byte 0 and byte 1 of the greeting and appends three bytes
  to the `Vec<u8>` at encoder `+0x10` (capacity), `+0x18` (pointer), `+0x20` (length): byte 0, byte 1, then 0.
  Each append checks `len == cap` and calls the shared grow helper `0x231e050` with `(vec, len, 1, 1, 1)`.
  It stores result tag 8 (`Ok`).
- This is `<&TcpGreeting as Encode>::encode` for the type in `src/net-utils/src/gossip/greeting.rs`
  (`send_abci: bool`, `broadcast_group: BroadcastGroup`, `id: TcpId`), as `src/bincode-fork/src/enc.rs` notes.
- The capacity is used three ways: the first append compares memory (`cmp %rsi,0x10(%rdx)` at `0x2cd8284`),
  the second reloads it after the first byte store (`mov 0x10(%rdx),%r9` at `0x2cd829d`), and the third reuses
  that register across the second byte store (`cmp %rsi,%r9` at `0x2cd82b0`).

## Rebuild

[`harness/tcp.rs`](harness/tcp.rs) models the greeting and [`harness/lib_tcp.rs`](harness/lib_tcp.rs) is the
VecWriter encoder model of `RE-005-node115-serialization-vec-writer-twins/harness/lib_enum_order.rs` (which
rebuilds `0x2cd6de0` from the same code unit) with `bool`, `u8` and `&T` impls added. [`rebuild.py`](rebuild.py)
compiles 22 configurations with rustc 1.95.0 (edition 2021, opt-level 3, overflow checks, v0 mangling) through that
packet's `fde_packet.py` and compares the out-of-line `<&Greeting as Encode>::encode` with the target.
`take_ref` takes the function's address so that it stays out of line; in the target it is out of line with one
caller, and no source-level reason was found.

| Source variant (ThinLTO, 4 CGUs) | Bytes | Equal non-relocation bytes |
| --- | ---: | ---: |
| `BroadcastGroup` as a two-arm `match` of `u32` encodes (derive shape) | 312 | 47 / 236 |
| `bool` through `u8::encode`, two-arm `match` | 315 | 24 / 236 |
| `*self as u32`, varint function not inlined | 209 / 211 | 11 / 197-199 |
| `*self as u32`, varint function `#[inline]` | 257 | 35-38 / 236 |
| same, 1, 2 or 16 CGUs | 257 | 35-38 / 236 |
| same, `#[inline(never)]` on the `&T` impl instead of taking the address | 263 | 15 / 236 |
| same, without crate-graph LTO (default or `-Clto=off`) | 203 / 184 | 9 / 6 |

`results.json` has every build. **No configuration reproduces the 248-byte body** (lengths 184 to 315).

The closest form (257 bytes) has the same three appends and grow calls but loads the capacity once, before the
first store, and keeps it in a register for all three compares. The `match` form (312 bytes) writes the group
byte in two arms and compares memory at every append. The target sits between them: after the first byte store
the capacity must be reloaded, after the second it need not be. Neither form, nor the CGU count, the LTO mode,
the out-of-line device or the `bool` path, produces that mix.

## Inference and open question

- Inference: the reload means the compiler could not exclude that the first byte store writes the capacity field,
  but could exclude it for the second. That points to alias information (`noalias` scopes from inlining, or
  capture of the encoder before the store) that differs between the first field and the other two. Which source
  or inlining order produces that was not found in the time box.
- Not tried: the real bincode 2 derive and config type parameters, separate crates for the greeting type and the
  wrapper, and builds with the dependency graph of the node.

## Reproduce

```sh
p=research/work-items/RE-005-i3907-greeting-writer-rebuild-attempt
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/rebuild.py    # rebuilds the 22 candidates (about 70 s) and checks results.json
```

[offline.log](offline.log) holds the output.
