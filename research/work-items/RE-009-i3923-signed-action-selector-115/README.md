# Signed-action body selector 0x38d96c0 (node 115)

Window: node #115 0x38d96c0..0x38d9c54 (1,428 bytes, one complete .text FDE), component action-wire.

## Observations (from #115, static)

* Callers: 0x38d8634 inside the signed-action decoder 0x38d8420 (see RE-012-node115-gossip-nv-mempool),
  and 0x3c263f0. Arguments: the remaining body slice and a flag that permits the third form.
* Empty input gives error tag 0x8b. Otherwise an error value with tag 0x8b is built and passed to the
  error drop glue 0x38f6320 (the eager drop of an ok_or argument), then the selector byte is read.
  A byte of 3 or more gives error tag 0xb2 carrying the byte.
* Selector 0: rmp_serde Deserializer over the rest (ReadRefReader, max depth 32) and
  Deserialize for Action 0x36b6980; an rmp_serde error is wrapped as error tag 0xc0. When the flag is
  clear and the decoded action has tag 0xba, the result is error 0x121 and the action is dropped
  through 0x38f74f0.
* Selector 1: 0x36ac420 (Ok tag 0x1a2, 0x58-byte body) wrapped as action tag 0x94.
* Selector 2: with the flag clear, error 0x121 before any decoding; otherwise 0x3c262a0
  (0x68-byte body) wrapped as action tag 0xba.
* The Ok paths build a 0xf0-byte action in a local and memcpy it to the result.

## Reconstruction

crate/src/lib.rs is a stand-in crate: decode_action is the reconstructed function. The error
type E, Action and the two bodies are layout models with the sizes, tags and niches recovered from
node 115 (listed in the crate header comment), not the original definitions. Callees are opaque stubs.
Source details that the comparison depends on (each alternative listed was built and differed):

* the selector byte comes from b.iter().next().ok_or(E::V139)? and the rest from as_slice();
  split_first, a slice pattern, b[1..] and b.get(1..) change the order of the pointer and length updates
  or drop the eager error drop;
* the selector is converted by a TryFrom-style function before the match, and the flag check for
  tag 0xba sits after the match;
* the rmp path goes through a helper that builds the Deserializer and calls set_max_depth(32)
  (a Deserializer local in the match arm gives a larger frame);
* Action carries a nested niche (inner enum in variant 20, tags 0x86..0xe1 for the rest) and has a
  large drop glue; with a flat tag the flag check compiles to setne/or instead of two branches;
* the E and Action drop glue have other callers (drop_result, drop_error), as in node 115; with a single
  caller LLVM inlines the eager E drop.

## Result (check.log)

check.py builds crate/ with cargo +1.95.0 (ThinLTO, opt-level 3, overflow checks, 16 codegen units),
staticlib. The candidate symbol is 1,428 bytes: 1,404/1,404 bytes outside the 6 relocation fields are
equal, 1,407/1,428 raw-equal. All six relocation destinations are pinned in check.py (EXPECT): the E
drop glue 0x38f6320, 0x36ac420, Deserialize for Action 0x36b6980, 0x3c262a0, the Action drop glue
0x38f74f0 and the memcpy GOT slot 0x64df508. CFI rows are equal after rebasing pc; neither side has an
LSDA. The callees are not claimed by this packet.

## Not done

* The caller 0x38d8420 (1,374 bytes) built in the same crate keeps the same size and instruction
  count but schedules the signature-limb and nonce stores differently (72 differing lines); it is
  not registered.
* The original type definitions are not recovered; relocation fields are compiler-emitted against
  stub symbols and their node 115 destinations are checked, not linked.
