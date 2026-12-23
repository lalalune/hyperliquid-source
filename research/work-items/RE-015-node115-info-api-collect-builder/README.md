# RE-015: info-api builder 0x2b91db0 (479 bytes) rebuilt from a clean-room layout model

Result: the complete #115 FDE at 0x2b91db0..0x2b91f8f (479 bytes) equals the function
Src::build compiled from src/main.rs with rustc 1.95.0 (release, ThinLTO, overflow checks on) outside its
7 relocation fields. The exception table (40 bytes) is equal and every relocation resolves to one #115
destination (offline.log). One window, 479 bytes, registered under info-api in
research/byte-windows/fp-info-api-collect-builder.json.

## Observed in #115 (static disassembly)
- Owner: research/work-items/RE-001-node115-function-owners/owners.tsv.gz gives component:info-api (lead,
  callers-first-party): the only caller is info-api 0x2a389f0 (two call sites, 0x2a38afb and 0x2a38ebc).
- Input fields read through the receiver: Vec of 0xa0-byte rows at +0x168, Vec of 0x78-byte rows at +0x1b0, a
  two-variant enum at +0x218 whose first word is a VecDeque capacity (i64::MIN selects a BTreeMap with root,
  height and length at +0x220, +0x228, +0x230; deque rows are 0x68 bytes), and an f64 at +0x248. The field
  at +0x90 is captured by address in the first collect.
- Output: {Vec, Vec, Vec, f64} (0x50 bytes), built by three calls, each with one caller: 0x2371da0 (iterator
  passed by pointer: slice begin/end plus two captured pointers, a stack ZST and receiver+0x90), 0x236e390
  (slice begin/end in registers, no captures) and 0x2374fc0 (9-word iterator enum: BTreeMap Iter or, with tag
  2 in the front-handle word, a VecDeque Iter).
- Unwind: a panic in the third collect drops the second Vec (0x2ca9f40) and then the first (0x2c8ce70); a
  panic in the second drops the first; the cleanup drop of the second Vec has a terminate edge to
  core::panicking::panic_in_cleanup (GOT slot 0x64df4c0 -> 0x1680cab, registered node115-std-1680cab).

## Inferred (fixed by the match, not proven to be the original source)
- The +0x218 field is a MapOrDeque-style enum { Deque(VecDeque<(K, V)>), Map(BTreeMap<K, V>) } whose iter()
  method is marked inline and returns an enum of the two std iterators.
- The first collect's closure is a move closure over a reference to a ZST local and a reference to the
  +0x90 field; the iterators are named locals (their stack slots are not shared).
- The rows of the second and third Vec have a drop that may unwind; the first Vec's rows do not.

## Stand-ins (not known)
Type and field names, row contents, closure bodies, the padding arrays of the repr(C) receiver and the row
types RA/RB/RC are invented. The three collect functions are kept out of line with a generic
inline(never) col function (same signature and ABI as FromIterator::from_iter); in #115 they are
separate functions in another part of .text, which is what this models. Their bodies (0x2371da0,
0x236e390, 0x2374fc0) are not compared here.

## Files
- src/main.rs, Cargo.toml, Cargo.lock, rust-toolchain.toml: the probe crate.
- rebuild.py: build (--build DIR), extract, compare with #115 (comparison code of RE-001-node115-alt-l1map-rows).
- records.json, bodies.bin: the stored function (relocation fields zeroed), its relocations and resolved operands.
- offline.log: the commands and outputs behind the numbers above.
- tests/test_node115_info_api_collect_builder.py: replay, one-byte and exception-table mutations, operand
  list, registry row.
