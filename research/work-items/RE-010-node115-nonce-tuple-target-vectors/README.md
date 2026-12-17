# RE-010 #3914: target-run vectors for one nonce tuple (`tuple::read_tuple`)

- Component ID: `l1-shared` (issue #3914). This validates the `tuple-prefix` step of
  `RE-004-node115-nonce-key-decode` and, through it, `node115-nonce-text` on the target's own list reader.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: base `e6498bc2a`; guard-order rows added at base `453104328`, the guard-before-has-next rows
  at base `1e9cc95b8`. No reference source is used.
- Claim status: rows and patch controls are observations of the target bytes run in the shared
  interpreter. That `node115_nonce_key_decode::tuple::read_tuple` agrees on them is a measured result over
  the selected inputs, not a proof.
- Scope included: the tuple element reader `0x1ddf3b0..0x1ddf7bf`, its has-next helper `0x1dbe700`,
  end_seq `0x1d77cf0`, the quoted key chain validated in `RE-010-node115-nonce-quoted-field-target-vectors`,
  the ordered list `0x2923da0` and its visitor `0x1e29f50`, deserialize-u64 `0x1d772e0`, parse_integer
  `0x1d76380`, the number tail `0x1d75ea0`, exponent `0x1d76760`, the long-integer and f64 assembly code
  `0x5c51b90`, `0x5c515f0`, `0x5c50e60`, `0x5c50df0`, `0x5c52460`, `0x5c525c0`, `0x5c52670`, VecDeque
  growth `0x4560af0` and `RawVec<u64>::grow_one` `0x43bbcd0`, and the error positioning code. All 36
  entries are checked as exact FDE extents, and 12 slot relocations are checked.
- Scope excluded (hooked): the line/column helper, the error box constructor, `peek_invalid_type`,
  `invalid_type`/`invalid_value` (slots `0x64e0900`/`0x64e0910`), `invalid_length`, the hex error
  constructor, error drop `0x1daeb80`, allocator calls, memcpy/memmove, dealloc and the panic slots.
  The outer sequence is entered only for its first element.

## Question

`RE-004-node115-nonce-key-decode/tuple-prefix` projected `read_tuple` from operands and ran only Rust
("Only independent Rust runs"; "No target execution"). Does `read_tuple` reproduce the original element
reader, including recursion guards, separators, missing elements, the key, the strictly increasing list,
number forms and the closing delimiter, with the error that wins in each case?

## Reproduce

From the repository root, offline. The ELF is read, never executed. Interpreter: the shared
`tools/x86_115.py`. Rust 1.95.0.

```sh
python3 research/work-items/RE-010-node115-nonce-tuple-target-vectors/verify.py --rust
CARGO_TARGET_DIR=work/target/nonce-key-decode cargo +1.95.0 test --offline --locked --all-features --manifest-path src/node115-nonce-key-decode/Cargo.toml
cd src/node115-nonce-key-decode && cargo +1.95.0 clippy --offline --locked --all-features --all-targets -- -D warnings
```

`verify.py` checks the digest, FDE extents and slots, runs `0x1ddf3b0` for every case, compares
`vectors.tsv` and `verification.json`, and reruns all cases under ten one-byte code patches. `--rust`
also runs the Rust test and four corrupted-vector controls. A run takes about 13 s plus the Rust build.

## Harness

The deserializer record is the one of the quoted-field packet, plus the mode byte (`+0x48`, nonzero
disables the guard) and the remaining depth (`+0x49`). The reader gets `rdi` = output and `rsi` =
SeqAccess `{de, first = 1}` with the cursor at 0, so its first has-next call returns true for every
case (no row has the first non-blank byte `]` or none; `verify.py` requires this). Hook contracts are those
of the quoted-field packet, plus:

- An error row is named by the tuple reader's active call: the return address at its fixed frame
  (`rsp` after the prologue, minus 8), for example `0x1ddf60b` = list, `0x1ddf54d` = close. A panic slot
  reached by `call *` from the reader itself pushes no return address in the interpreter, so it is named
  `tuple` by its frame. Re-wrapped errors keep the phase in which they were created.
- `invalid_type`/`invalid_value` record the `Unexpected` tag and payload (f64 bits or i64) and return an
  unpositioned error, which `fix_position` positions.
- Allocator calls of `RawVec<u64>::grow_one` allocate `new_cap * 8` bytes; deallocations must name a
  live block of at least the given size.

## Evidence

`vectors.tsv` has 1,901 rows: input, mode, depth, result, final cursor, final depth. Results are
`ok:<key>:<values>` or `<phase>:<kind>[@index]`. Cases: a mode/depth grid (28), 56 structural shapes in two
guard settings (112), 39 number tokens in three list positions (117), increasing lists of 0..40 values
with a duplicate and a descending pair (119), depths 0..5 on two tuples (12), guard order with mode 0 (23:
five non-`[` tuple openers at depths 0 and 1, five non-`[` lists at depth 2, and `[`, `[ `, `[]`, `[ ]` at
depths 0 and 1), every non-blank prefix of three tuples (191), twelve bytes at every position of a 50-byte
tuple (599; the one starting with `]` is left out) and 700 seeded mixtures. Results: `ok` 484; `key` 814
(`len` 294, `byte` 279, `syntax` 223, `type` 18); `list` 468 (`syntax` 186, `panic` 123, `type` 85,
`invalid_type` 56, `invalid_value` 18); `next1` 11; `next2` 36 (codes 7: 14, 5: 9, 2: 8, 21: 5); `close` 36
(22: 18, 2: 14, 21: 4); `missing` 10; `open` 28; `peek` 7; `tuple` 7.

Target observations:

- Guards: with mode 0, depth 0 panics through slot `0x64df848` (location `0x6422b68`) before `[` is
  consumed, depth 1 gives code 24 at index 1 and leaves the depth byte at 0, depth 2 gives code 24 from
  the list, and depth 3 succeeds. A nonzero mode skips both guards (depth 0 succeeds). A list-level
  depth-zero panic is unreachable here because the tuple's guard fires first.
- Every success restores the depth byte (484 rows, 100 of them with a nonzero mode). With mode 0, a
  list code 24 or an ordering panic leaves it one lower (71 and 112 rows); with a nonzero mode the
  ordering panic leaves it unchanged (11 rows).
- Guard order: each reader compares the opener with `[` before its guard (tuple `cmp edi, 0x5b` at
  `0x1ddf46f` before `cmp byte [r14+0x48], 0` at `0x1ddf478`; list `0x1e29fcf` before `0x1e29fd8`). With
  mode 0, `x`, `{}`, `"a"`, `0` and ` x` at depth 0 or 1 give `open:type:tuple` with the depth byte
  unchanged (no panic, no code 24), and a list of `1`, `"1"`, `{}`, `null` or ` x` at depth 2 gives
  `list:type:list` with the depth byte back at 2.
- The tuple's guard also precedes its first has-next: `0x1ddf478..0x1ddf492` are followed by the cursor store
  `0x1ddf4a1` and the call `0x1dbe700` at `0x1ddf4b9` (return `0x1ddf4be`). With mode 0, `[`, `[ `, `[]` and
  `[ ]` give the panic at depth 0 and `peek:syntax:24@1` at depth 1 (cursor 0, depth byte 0), not the
  has-next result: at depth 2 the same inputs give `next1:syntax:2` (`[`, `[ `) and `missing:len:tuple:0`
  (`[]`, `[ ]`).
- Separators: end of input after `[` gives 2 from `next1`. After the key, end of input gives 2, a comma
  then end of input gives 5, a comma then `]` gives 21 and any other byte gives 7 (`next2`).
  `]` after `[` or after the key gives `invalid_length(0|1)` with expectation `0x6421578`.
- The list must be strictly increasing. Duplicates and descending pairs panic through slot `0x64df6b8`
  (`0x1680e80`) with `rdi` = `0x7c958c` (the message; `rsi` = 31 in the disassembly), with the cursor
  already after the list's `]`.
- Numbers: `01` gives 13; `1.` and `1e` give 13; `1e400` gives 14; `.1` reaches `peek_invalid_type`
  with expectation `0x641ff40` (`list:type:u64`). `-1` gives `invalid_value(Signed(-1))`. `-0`, `1.0`,
  `1e2`, `1e-2`, `0e0`, `2^64` and longer integers become f64 values and give `invalid_type(Float)`, for
  example `-0` as bits `0x8000000000000000` and `1e-2` as `0x3f847ae147ae147b`.
  `18446744073709551615` and `9007199254740993` are accepted exactly.
- Closing: after the list, `,]` gives 21, `,5` or any other byte gives 22 and end of input gives 2. A
  list error wins over a bad closer.
- Forty values end in a VecDeque of capacity 64 with head 0 (`grow_one` doubles from a minimum of 4),
  and the record keeps them in order.

## Implementation and comparison

`src/node115-nonce-key-decode/tests/tuple_target_vectors.rs` (MIT, independent; feature `tuple`) reads
the packet's `vectors.tsv`, or the directory in `NONCE_TUPLE_TARGET_VECTORS`. For all 1,901 rows,
`read_tuple` agrees with the target. Successes must match key, values and consumed length (the final
cursor). Each error must map to its phase and kind: `ExpectedOpen` = open type error, `DepthZero` =
tuple panic, `DepthOne` = peek code 24, `Missing(n)` = missing length n, `Separator` = next1 code 2 or
next2 codes 2/5/7/21, `Key(..)` = the key mapping of the quoted-field packet, and for `List(..)`:
`DepthOne` = list code 24, `OrderingInvariant` = the ordering panic, and `NotAdmitted` = any other list
error. `ExpectedClose` = close codes 2/21/22. No crate source changed. Five alternatives are refuted by
target rows: no recursion guard (85 rows), a budget one level deeper (depth + 1 for depths 1..254; 78), the
tuple's guard checked before its `[` (10), the list's guard checked before its `[` (5) and the tuple's guard
checked after its first has-next (8).

Controls (in `verification.json`): ten one-byte target patches each change rows. They change the tuple
opener (1,878 rows), the tuple guard polarity (1,859), key width 20->19 (1,310), the second missing length
(5), the has-next closer (653), the trailing-comma code (10), strict increase `jb`->`jbe` (44), the
end_seq code 22->23 (18), the leading-zero code (13) and the list guard polarity (949). Four
corrupted-vector runs make the Rust test fail with exit 101: a success value, a consumed length, the
phase of a separator error and the phase of a list error.

## Correction (review finding)

The first 1,878 rows had no mode-0 row with a non-`[` tuple opener at depth 0 or 1, and no mode-0, depth-2
row whose list does not open with `[`. Moving the depth match ahead of the `[` check in
`src/node115-nonce-key-decode/tuple.rs`, or the guard ahead of the list's `[` check in
`src/node115-nonce-text/src/lib.rs`, therefore still passed the vector test. The order of the model was right
but not pinned. The 15 guard-order rows above pin it: with either source mutation the test now exits 101, at
row `78 0 0` (model `DepthZero`, target `open:type:tuple@0`) and at the depth-2 row of `[K,1]` (model
`List(DepthOne)`, target `list:type:list@44`). All earlier rows are unchanged.

A second review found that those rows pin the guard against the `[` check but not against the first
has-next. Moving the depth match in `tuple.rs` after `pos += 1`, the blank skip and the end/`]` test (M3)
still passed all 30 unit and 3 vector tests: no mode-0 row at depth 0 or 1 opened with `[` and then ended or
closed. The 8 rows `[`, `[ `, `[]`, `[ ]` at depths 0 and 1 (target above) now pin it. With M3 the test exits
101 at row `5b 0 0` (model `Separator`, target `tuple:panic:64df848:6422b68`). The list's counterpart (its
guard moved after its first `]`/element test in `node115-nonce-text`) was already refuted by a seeded row
(empty list at mode 0, depth 2: model `Ok`, target `list:syntax:24@51`) and by that crate's
`adversarial.rs`. The 8 rows are inserted after the guard-order rows; all 1,893 earlier rows are unchanged.

## Results and limitations

- 1,901 target-run cases, 0 mismatches against `read_tuple`. Selected inputs, not a proof or byte identity.
- Error positions, the cursor and the depth byte after failure are recorded but not modelled by
  `read_tuple`, so they are not compared. Hook contracts above are assumptions; panic messages, error
  text, allocator failure and host-capacity failures are not reproduced.
- The outer sequence's continuation (comma handling before later elements) and the map that receives
  the records are outside this packet.
- No component gate is requested. All four `l1-shared` gates stay false.

Next question: show that the nonce map read at `+0x3af0`/`+0x4660` by the five slot callers of
`0x64e7ef0` is the map filled by the `address_to_nonce_set` decoder.
