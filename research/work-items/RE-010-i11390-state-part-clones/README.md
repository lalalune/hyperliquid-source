# RE-010-i11390-state-part-clones: seven node records and two vector clones match outside relocations

Issue #11390, item "Separate first-party owners from library code" (these nine functions were listed as uncompared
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
| `0x2cd8720..0x2cd915b` | 2,619 | 2,399 | clone of the perpetual oracle record, 0x1b0 bytes | risk |
| `0x565b440..0x565be7b` | 2,619 | 2,435 | the same clone, second copy | risk |
| `0x57bbd90..0x57bbfcf` | 575 | 519 | replaces the broadcaster policy of the mempool if it differs, returns whether it did | consensus |
| `0x5b431e0..0x5b43407` | 551 | 526 | vector clone, 144-byte rows with one text | foundation, rust-alloc |
| `0x2321d00..0x2321e28` | 296 | 288 | vector clone, 96-byte rows of three averages | foundation, rust-alloc |

10,921 of the 11,709 bytes lie outside relocation fields and all of them are equal; the other 788 are 197 operands, each
resolved in the node.

The first seven are node code: six derived `Clone` bodies and one update of node records with library code inlined, so they
are registered without a dependency tag. The last two are plain `Vec::clone` instances, tagged as their registered sibling
`0x5b45200`. `0x29f5860` is the compiler's clone of a pair, but apart from the copied id it is the order clone.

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
- **Oracle.** Clone order: vector of 96-byte price rows at +0, 32-byte guard at +0x190, reference oracle at +0x18, map and
  guard at +0xb0, maps at +0xf0, +0x110, +0x130, +0x150, last the map at +0x170. It is a perpetual oracle record,
  not a dex registry entry. The two copies differ only in operands.
- Every map operation of the fee state (four functions) and of the block (eight references) goes to a node function equal to
  the rebuilt instance. That ties the row sizes of the maps to the node.
- In the oracle clones 25 of 40 map operations go to an equal function. The other 15 do not: the rows of
  the maps at +0x18, +0x58, +0x90 (all three in the reference oracle), +0xb0 and +0x170 are stand-ins, as are those of the
  price vector, so this packet fixes the place and size of these fields but not their row types. `census.json` lists each one.
- **Broadcaster policy.** `0x57bbd90(to, from)` compares the word at +0x30, the byte at +0x38 and the two ordered sets at +0
  and +0x18 with the same record at `from + 0x50`. If all agree it returns false. Otherwise it clones the record, drops the old
  sets, stores the new one and returns true. The same store sits on the unwind path of the drop, as for a plain assignment.
- **`0x5b431e0`.** Row: two optional doubles at +0 and +0x10, the text at +0x20, words up to +0x68, a double there, 24 bytes at
  +0x70 and a flag at +0x88. Of 360 field orders built last, 3 give this body. They differ only in where
  the two optional doubles stand relative to the four words at +0x48.
- Not equal: the drop glue on the unwind paths, `0x5b28450` (same size), `0x4f33110` and `0x4f33060` (longer in the node).
  They are registered elsewhere; here only their place in the caller identifies them. The same holds for the drop glue of
  the oracle clones (eight of nine operands in each copy).

## Inferred

- Names. The bytes fix sizes, order and which parts are copied as a whole, not what a field means. The five words of a
  certificate other than the round are unnamed.
- `risk` as owner of the oracle clones: the component's scope names oracles. Their callers are uncompared functions of 8 to 24 KB.
- `consensus` for `0x57bbd90`: [RE-008-node115-consensus-validator-history-trace](../RE-008-node115-consensus-validator-history-trace/README.md)
  reads the call as a new broadcaster policy. Its key types are stand-ins (20-byte keys): both tree clones it calls are equal functions,
  but the comparison (two calls), the drop (two) and the iterator step (one) have other bodies.
- Declaration order follows from the order of loads and stores. Other orders were built and differ: 16 for the order core and
  5 for the timeout certificate. For a certificate, 85 combinations of field order and hash type were tried and one fits.
- Owners: the order core is registered under `orderbook`, the callers of the fee clone work on fee user states, and
  [RE-008-node115-consensus-multistep-trace](../RE-008-node115-consensus-multistep-trace/README.md) reads `0x4fb4830` as the block clone.

## Build devices (no claim about the node's source)

- Codegen units. The fee clone matches with the setting left out, as in the node's profile. The block clone needs an
  explicit count (4, 8 and 16 work; unset gives 1,804 bytes) and the order clones need 5 (unset gives 1,450). In a crate this
  small the unset build merges units differently. What matters is that `Vec::clone` of the child orders is compiled
  in another unit than the order clone.
- `row` needs an explicit count: a `Vec::clone` compiled with the length bound in sight has no capacity check. `0x2321d00`
  has none and `0x5b431e0` and `0x5b45200` have one, so the check tells how much was inlined, not what the row is.
- `small` builds fees, policy and both rows together with the setting left out. `0x2321d00` matches only there: alone it has
  217 bytes, or 318 (the body of `0x5b45200`) with an explicit count.
- `policy::drain` is a second user of one set. It keeps `dying_next` out of line, as in the node; without it the body has 437 bytes.
- `order` is instantiated twice (`m0`, `m1`), which sets the unit split.
- The oracle clones match with the setting left out (8 units work too).
- `Oracle<M, G>` is generic over the block at +0xb0 and over the last map. A grid of the possible parameters was built: without
  `G` the body has 2,682 bytes, with `G` alone 2,827 or 2,418, with both 2,619. The compiler inlines the clone of a
  parameter field earlier than that of a concrete one, which decides whether a map is moved whole or as tag and payload.
- `Rates<T>` and `Digest<T>` are generic. Without the parameter the compiler turns their clone into one block copy,
  and the bodies differ (554 bytes for the fee state).

## Open

- The row types of the oracle maps listed above.
- **Ring rows of the untriggered orders** `0x561ad60` (2,018 bytes) and `0x50f2fd0` (2,370): the clone of the row
  (order id, untriggered order) inside a ring clone gives 2,017 and 2,370 bytes. One instruction differs in each: the node
  compares the order tag as 8 bytes, the build as 4. LLVM shrinks that compare when the load has one use and a known range. About 40
  shapes of the tag, the key and the enum did not change it. Not registered.
- **Ring rows with two maps** `0x561c770` (537) and `0x50f3e40` (812): with each map in a one-field struct 537 and 810 bytes; the
  order of three stores differs in the first. Not registered.
- `0x5b455a0` (441) and `0x23222c0` (410) clone the same 72-byte row, with and without the capacity check. Best build 0.83 similar.
- `0x2515520`, `0x4509520` (344) and `0x4fd3ba0` (360) clone one 40-byte ring row; a row (16 bytes, (optional word, flag)) gives both
  lengths (4 and 2 units), but loads the fields in another order.

## Reproduce

Rust 1.95.0; the harness needs the vendored tikv-jemallocator 0.6.0 of its lock file and no download.

```sh
d=research/work-items/RE-010-i11390-state-part-clones
sh $d/build.sh work/state-parts          # six builds; nothing is run
python3 -B research/work-items/RE-001-i11390-p03-ipv4-set-debug-entries/packet.py --packet $d --verify work/state-parts/objs
python3 tools/run_tests.py --only test_i11390_state_part_clones_115.py
```
