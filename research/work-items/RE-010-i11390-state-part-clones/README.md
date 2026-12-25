# RE-010-i11390-state-part-clones: four derived clones of order, fee and block records match outside relocations

Issue #11390, item "Separate first-party owners from library code" (these four functions were listed as uncompared
functions of the Rust sysroot). Target node #115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses, ends exclusive.
Claim status: observation for the bytes, layouts, clone order and call destinations; inference for type names, field
names and owners. Static comparison only: neither the node nor the harness is run. No gate is requested.

## Result (from [offline.log](offline.log))

| Function | Bytes | Raw-equal | What | Component |
|---|---:|---:|---|---|
| `0x2456310..0x24567c7` | 1,207 | 1,156 | clone of the untriggered order: trigger order or trailing stop, 0xd8 bytes | orderbook |
| `0x29f5860..0x29f5d26` | 1,222 | 1,170 | clone of the row (order id, untriggered order) | orderbook |
| `0x5b49e20..0x5b4a113` | 755 | 717 | clone of the fee state of one user, two maps | fees |
| `0x4fb4830..0x4fb4f79` | 1,865 | 1,777 | clone of the consensus block, 0x130 bytes | consensus |

4,805 of the 5,049 bytes lie outside relocation fields and all of them are equal; the other 244 are 61 operands, each
resolved in the node.

All four are node code: derived `Clone` bodies of node records with library code inlined, so they are registered without a
dependency tag. `0x29f5860` is the compiler's clone of a pair, but apart from the copied id it is the order clone.

## Observations

- **Order.** Word 0 is 2 for a trigger order, else the tag of the first field of the trailing stop. The order core inside
  is the 0xb8-byte record of [RE-006-node115-order-core-clone](../RE-006-node115-order-core-clone/README.md), at +8 or +0.
  A trigger order adds a price at +0xc0 and two bytes at +0xc8; a trailing stop adds two optional prices at +0xb8 and a
  16-byte two-variant field at +0xc8.
- **Fee state.** +0 optional schedule: 32 bytes of rates, a double at +0x28, an optional second set (64 bytes, then a
  nonzero date word at +0x70) and a double at +0x78. Map user to u64 at +0x80, map of token states at +0xa0,
  optional date at +0xc0, optional 20-byte user at +0xc4. Its caller `0x5b528b0` is the registered `clone_into` of the
  user rows.
- **Block.** Vec of 32-byte hashes at +0; justification at +0x18, either a quorum certificate or a timeout certificate
  (round, certificate, map of timeouts) with an optional certificate; 12-byte time at +0x110, 20-byte proposer at +0x11c.
  A certificate is a signature map, five words with the round third, and a 32-byte hash.
- Every map operation (four functions in the fee state, eight references in the block) goes to a node function equal to the
  rebuilt instance. That ties the row sizes of the maps to the node.
- Not equal: the drop glue on the unwind paths, `0x5b28450` (same size), `0x4f33110` and `0x4f33060` (longer in the node).
  They are registered elsewhere; here only their place in the caller identifies them.

## Inferred

- Names. The bytes fix sizes, order and which parts are copied as a whole, not what a field means. The five words of a
  certificate other than the round are unnamed.
- Declaration order follows from the order of loads and stores. Other orders were built and differ: 16 for the order core and
  5 for the timeout certificate. For a certificate, 85 combinations of field order and hash type were tried and one fits.
- Owners: the order core is registered under `orderbook`, the callers of the fee clone work on fee user states, and
  [RE-008-node115-consensus-multistep-trace](../RE-008-node115-consensus-multistep-trace/README.md) reads `0x4fb4830` as the block clone.

## Build devices (no claim about the node's source)

- Codegen units. The fee clone matches with the setting left out, as in the node's profile. The block clone needs an
  explicit count (4, 8 and 16 work; unset gives 1,804 bytes) and the order clones need 5 (unset gives 1,450). In a crate this
  small the unset build merges units differently. What matters is that `Vec::clone` of the child orders is compiled
  in another unit than the order clone.
- `order` is instantiated twice (`m0`, `m1`), which sets the unit split.
- `Rates<T>` and `Digest<T>` are generic. Without the parameter the compiler turns their clone into one block copy,
  and the bodies differ (554 bytes for the fee state).

## Open

- **Oracle clones `0x565b440` and `0x2cd8720`** (2,619 bytes each). They clone one 0x1b0-byte perpetual oracle record, not a
  dex registry entry. The harness (`--cfg oracle`, 8 units) gives 2,682 bytes with the same order and the same kind of
  callees: vector of 96-byte price rows at +0, 32-byte guard at +0x190 cloned second, reference oracle at +0x18, map and
  guard at +0xb0, maps at +0xf0, +0x110, +0x130, +0x150 and +0x170. Two places differ: the node writes the clone of the last
  map straight to its slot, and it reads the 24-byte configuration at +0x78 through a pointer. Not registered.
- `0x2321d00` (296 bytes), the vector clone used by `0x2cd8720`, equals `0x5b45200` without the capacity check.
- `0x57bbd90` (575 bytes) is no clone. It compares two ordered sets, a word and a byte with those at +0x50 of its
  source and, if one differs, replaces them and returns true.

## Reproduce

Rust 1.95.0; the harness needs the vendored tikv-jemallocator 0.6.0 of its lock file and no download.

```sh
d=research/work-items/RE-010-i11390-state-part-clones
sh $d/build.sh work/state-parts          # three builds; nothing is run
python3 -B research/work-items/RE-001-i11390-p03-ipv4-set-debug-entries/packet.py --packet $d --verify work/state-parts/objs
python3 tools/run_tests.py --only test_i11390_state_part_clones_115.py
```
