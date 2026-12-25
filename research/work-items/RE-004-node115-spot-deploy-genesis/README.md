# Genesis of a deployed spot token (0x55c2510)

- Component: assets; dependencies: none. Issues: #3908.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `858cacd0eb`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (2,204 bytes, 2,088 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x55c2510` | 2,204 | main-u16 | `Assets: genesis of a deployed spot token, shorter state layout` |

Builds: `main-u16` is `harness/Cargo.toml`, 16 units.

**What the function does** (offsets from the code). `fn(out, state, mode, token, max_supply: &str, flag)`, the genesis step of a deployed spot token.

1. `max_supply` is parsed as a `u64` in decimal; a parse error is returned as error 0xbc.
2. The genesis on the ledger (state +0x80, callee 0x3bf5120) returns the balances, a small map that is a ring of sorted rows or a tree, and a price.
3. The name of the token is read once (0x421b2e0). For every balance an event (kind 0x8000000000000010) with a copy of the name and the amount in units of the token (amount divided by ten to the token's wei decimals, byte +0x49 of the 0x158-byte token row) goes to the log 0x3fbb2a0 with the user, the block time and the transaction hash (0x421dc00, only when the context tag is 1, else zero). Then the user gets a default row in the per-user table at +0x968.
4. If the price is not zero, every pair of the token whose second token is token 0 gets it in its book row (0x120 bytes, field +0x108).

Observed: bytes, offsets, strides, error tags, call targets and panic locations (`l1/src/spot_meta.rs:119:33`, `:590:25`, `l1/src/books.rs:19:47`). Inferred: all names, the meaning of `mode` and of the last flag, and the types behind the callees.

**What decided the match**

- `IntoIterator for L1Map` with the tree arm first in its `match`: this gives the node's order of the two conditional moves in `BTreeMap::into_iter`. With the ring arm first they are swapped.
- The conversion must be an ordinary function that rustc inlines itself. If only LLVM inlines it, the landing pads of the price loop become neighbours and are merged (2 x 3 bytes shorter).
- `Books::book_mut` stands in a crate of its own without `#[inline]`, so it is inlined only at link time and its `unwrap` has a landing pad of its own, as in the node.

**Build devices** (no claim about the node): two codegen units for the library crate `l1`, the crate `books`, the separate users of the row table in `rows.rs`, opaque callees with stand-in signatures that may unwind.

The harness also compiles `genesis_b` for the longer state layout. It is not equal to 0x55c2db0 (2,236 of 2,246 bytes, frame 0x20 larger) and is not registered here. 0x2c52480, a third copy for the shorter layout, is not equal either (2,204 of 2,212 bytes).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 20 referenced symbols: 8 different body; 6 equal body; 2 same length; 2 not compiled by this harness; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `l1::state::event_hash` | `0x421dc00` | L1 transaction hash from chain, height, index and sub-index: ABI or MessagePack  (RE-010-i3914-l1-shared-relocations-wave3) | different body: 75 bytes built, 1393 in the node |
| `l1::state::token_name` | `0x421b2e0` | bound to symbol /^_RNvNtCs[0-9A-Za-z]+_17hl_re004_moves_l15state10token_name(\.l (RE-004-node115-direct-spot-flows) | different body: 147 bytes built, 331 in the node |
| `l1::state::ledger_genesis` | `0x3bf5120` | nothing | different body: 95 bytes built, 3731 in the node |
| `l1::state::SinkA::send` | `0x3fbb2a0` | Action dispatch record vote event (log copy) at (RE-010-i3924-action-dispatch-relocations-wave2) | different body: 275 bytes built, 384 in the node |
| `core::ptr::drop_in_place<l1::state::Event>` | `0x5631820` | Action dispatch event_drop vote event (timed copy) at (RE-010-i3924-action-dispatch-relocations-wave2) | different body: 76 bytes built, 363 in the node |
| `core::ptr::drop_in_place<l1::small_map::L1Map<[u8; 20],u64>>` | `0x5643b50` | core (rustc-1.95.0-sysroot) _ZN4core3ptr219drop_in_place$LT$hl_w20_unb_probe..Ma (RE-002-node115-wave20-iterator-owner-link) | different body: 171 bytes built, 155 in the node |
| `alloc::collections::btree::map::IntoIter<K,V,A>::dying_next` | `0x51dcbd0` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 769 fixed bytes differ |
| `indexmap::map::IndexMap<K,V,S>::hash` | `0x4ef4560` | indexmap (1.9.3,2.5.0) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$4hash17h7e1814 (RE-002-node115-indexmap-hash-calls-link) | different body: 403 bytes built, 363 in the node |
| `indexmap::map::core::entry::Entry<K,V>::or_default` | `0x582c250` | indexmap (2.7.1) _ZN8indexmap3map4core5entry18Entry$LT$K$C$V$GT$10or_default17h3 (RE-002-node115-indexmap-wave21-default-link) | different body: 1317 bytes built, 164 in the node |
| `hashbrown::raw::RawTable<T,A>::find` | `0x4eff000` | hashbrown (0.12.3,0.15.2,0.17.2) _ZN9hashbrown3raw21RawTable$LT$T$C$A$GT$4find17 (RE-002-node115-indexmap-raw-groups-link) | same length, 51 fixed bytes differ |

Panic locations in first-party files: the node names `l1/src/books.rs:19:47`, `l1/src/spot_meta.rs:119:33`, `l1/src/spot_meta.rs:590:25`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-spot-deploy-genesis/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-spot-deploy-genesis/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
