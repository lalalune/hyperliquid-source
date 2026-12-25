# RE-010-i11390-phantom-ring-clones: eleven ring and vector clones match outside relocations

Issue #11390, uncompared functions of the Rust sysroot. Target node #115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses, ends exclusive.
Claim status: observation for the bytes and call destinations; inference for type and field names and for the phantom type.
Static comparison only: neither the node nor the harness is run. No gate is requested.

## Result (from [offline.log](offline.log))

| Function | Bytes | Raw-equal | What | Build |
|---|---:|---:|---|---|
| `0x2515520..0x2515678` | 344 | 336 | ring clone fold, margin tier rows (40 bytes) | `tiers4` |
| `0x4509520..0x4509678` | 344 | 336 | the same body, second copy | `tiers4` |
| `0x4fd3ba0..0x4fd3d08` | 360 | 352 | the same rows, third copy | `tiers` |
| `0x5b455a0..0x5b45759` | 441 | 432 | `Vec::clone`, 72-byte order rows of the wire, with capacity check | `wire2` |
| `0x23222c0..0x232245a` | 410 | 402 | the same rows, without the check | `wire` |
| `0x561ad60..0x561b542` | 2,018 | 1,964 | row closure of a ring clone, (order id, untriggered order) | `order2` |
| `0x50f2fd0..0x50f3912` | 2,370 | 2,306 | ring clone `try_fold`, same rows | `order4` |
| `0x561e9f0..0x561eff7` | 1,543 | 1,445 | row closure of a ring clone, (validator L1 vote action, action tracker) | `votes8` |
| `0x50f6480..0x50f6bf0` | 1,904 | 1,781 | ring clone `try_fold`, same rows | `votes3` |
| `0x50f42e0..0x50f4575` | 661 | 621 | ring clone `try_fold`, state of the global vote action | `votes3` |
| `0x583f080..0x583f533` | 1,203 | 1,151 | `VecDeque::clone`, rows of 0xd0 bytes (stand-in row) | `ring` |

11,058 of the 11,598 bytes lie outside relocation fields and all of them are equal; every field is resolved in the node.
All are core or alloc instances, tagged like their registered siblings (`foundation`; `rust-core` or `rust-alloc`).

## Observations

- **Untriggered orders.** With prices and sizes as plain one-word structs the closure has 2,017 bytes and compares the order tag as
  4 bytes; the node has 2,018 and compares 8. This was the one difference left open by
  [RE-010-i11390-state-part-clones](../RE-010-i11390-state-part-clones/README.md). It goes away when price and size are
  generic structs with a phantom parameter and a derived `Clone`. The trigger order is the first variant; the other order of the variants differs.
- **Order rows of the wire.** The three words of the order type are copied field by field. A phantom-typed trigger price gives that.
  Of 1,260 field orders built, 9 give the body: flag, two words and 16-byte asset first, then a flag; the 16-byte optional id is last.
- **Margin tiers.** The row is an id and a record with a nonzero byte, a word and an optional word, in this declaration order and generic
  over the word. The hand-written clone in RE-001-tier-clone-3921d90 is explained by this derived one.
- **L1 votes.** The row is the 0xb0-byte action key and a 0x80-byte record: name, map with the key `()`, two doubles, map user to u64,
  a double, a 12-byte time, a flag. These are the types of
  [RE-002-node115-vote-tracker-clone-subtree](../RE-002-node115-vote-tracker-clone-subtree/README.md), which matches the tree form.
- **Global vote.** `0x50f42e0` has rows of 0x110 bytes: an optional global vote action (0xf0) and a map keyed by the same action.
  This is the unique-key state (quorum value, votes by value) under a key of size zero.
  The ledger had called it an optional key.

A likely reading of the first two points: `derive(Clone)` on a non-generic `Copy` struct is reduced to one copy of the struct, on a generic one it
stays a clone per field. So quantities of the node are probably generic over a market or unit type.

## What the references say

Panic locations, unwinding calls, allocator calls and constants are checked by content or by the node function they reach (`census.json`).
A callee that this harness compiles is marked "function equal" or "function differs". These differ, so only their place in the
caller ties them to the node; all but the row type are registered elsewhere:

- `0x561e9f0`, `0x50f6480`: the two `VecDeque::clone` calls (`0x58495e0`, `0x582e850`). Five other calls in each go to equal functions.
- `0x50f42e0`: the clone and the drop of the global vote action (`0x5102db0`, `0x50f10e0`) and the ring clone `0x583df00`. The harness inlines more in them.
- `0x583f080`: the `try_fold` `0x50f8a80`, the closure `0x561de40` and the drop. Its row is a **stand-in**: the match shows a ring
  with a stride of 0xd0 whose row clone stays out of line, and says nothing about the fields. RE-010-node115-exchange-state-clones
  registers both callees for rows (user, vault).

## Build devices (no claim about the node's source)

- Codegen units per build are in [build.sh](build.sh). They decide which of the fold, closure and `try_fold` stays out of line, and whether
  `Vec::clone` sees the length bound (then the capacity check goes).
- `FillA` and `FillB` in `untriggered.rs` and the second market module only fill units.
- `Option<u64>` for the asset stands for any tagged word of 16 bytes.
- The tier builds use rustc's local ThinLTO; the others `-Clto=thin` with the allocator shim of RE-001-node115-l1map-sampler.

## Open

- `0x561c770` (537 bytes): equal but for the order of three stores. `0x50f3e40` (812): best build 776 bytes in this round, 810 before. Phantom
  parameters on key, value or map, and the map in a second crate, change nothing. Not registered.
- `0x50f8760` (792): every build here inlines the clone of a string vector that the node calls (best 874 bytes). Not registered.

## Reproduce

Rust 1.95.0, nothing else; no cargo and no download.

```sh
d=research/work-items/RE-010-i11390-phantom-ring-clones
sh $d/build.sh work/phantom          # nine builds; nothing is run
python3 -B research/work-items/RE-001-i11390-p03-ipv4-set-debug-entries/packet.py --packet $d --verify work/phantom/objs
python3 tools/run_tests.py --only test_i11390_phantom_ring_clones_115.py
```
