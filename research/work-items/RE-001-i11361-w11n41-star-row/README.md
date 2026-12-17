# RE-001 #11361 / #3929: userStarState row conversion

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: info-api. Base/reference: `d448906aa` (full revision in
`environment.txt`). All new source is independently authored MIT Rust/Python.
No captured program was executed. No HTTP/node integration or shared files change.

## Bounded question and novelty

Recover the native response-row mapper at **ELF VA `0x2f19330..0x2f19518`**
(488 bytes, exact `.eh_frame` FDE), reached by `userStarState`. Its file offset
starts at `0x2f18330`; coordinates are derived from ELF sections, not assumed.
The function was absent from `research/byte-windows.json`, existing Rust and
packet README claims on the assigned coordinator snapshot. The previous worker
collector at `0x22bdb00` is unrelated and is not repeated here.

This packet supplies a complete safe Rust **semantic mapper with explicit
lookup-helper inputs**. It does not reconstruct those helpers, an ABI-compatible
function, the enclosing collector/sorter, the serializer, or a complete query.

## Reproduce

Run at repository root, without arguments or network:

```sh
python3 research/work-items/RE-001-i11361-w11n41-star-row/replay.py
(cd research/work-items/RE-001-i11361-w11n41-star-row && sha256sum -c MANIFEST.sha256)
```

Replay authenticates the entire target digest, checks FDE bounds, the poll vtable
and eight direct call operands, emits `static.txt`, interprets the mapper using
existing MIT `tools/x86_115.py`, compiles only the independent Rust, and compares
720 deterministic fixtures. Build products stay in the packet's ignored `build/`.
It reruns three Rust tests, eight in-memory instruction mutations and four Rust
semantic mutants. It emits full-function source/target hashes and lengths with
no masks; two independently compiled object functions must be byte-identical.
Dependencies: Python, local capstone/pyelftools and rustc 1.95.0; exact versions
and compiler build flags are in `environment.txt` and `replay.py`. No Cargo graph
or dependency download is introduced. Raw checks are retained in `replay.log`,
`doctor.log`, `verify.log` and `reproduce.log`.

## Direct observations

The existing query-map inventory associates arm 54 and vtable `0x6442960` with
`userStarState`. Replay independently checks its relocated poll pointer and the
following target-byte call chain (both timing paths where applicable):

`0x2979370 -> 0x29b09f0 -> 0x2a53be0 -> 0x2eed750 -> 0x2eed140 -> 0x2f19330`.

The full mapper instructions and focused caller operands are in `static.txt`.
The collector advances source records by `0x510`; the mapper itself receives the
current record in RDX, double-indirect query-key context in RSI, and output in RDI.

- Record `+0x378 == 0x8000000000000000` returns an absent row by writing only that
  sentinel at output `+0`. Other high-bit markers do **not** take this branch.
- Record `+0x4a0` points to a string header. Its pointer/length at `+8/+16` are
  cloned into separately allocated bytes before lookup. Empty names use pointer
  1 with no allocation. Negative signed lengths take an allocation-error call.
- Record `+0x408 == sentinel+1` excludes the row. `+0x408 == sentinel` selects
  a tree: `+0x410 == 0` excludes it, otherwise helper `0x35bea90` receives the
  query's exact 20 bytes and `+0x410/+0x418`. Result tag 1 excludes the row;
  success selects `returned_base + 2*returned_index + 0xe8`.
- Other `+0x408` values select a ring capacity. Helper `0x455ada0` receives the
  map and query. Its low return bit signals failure; otherwise RDX is a rank.
  Rank must be **strictly less** than length at `+0x420`. Add head `+0x418`,
  subtract capacity once when the sum is at least capacity, then select
  `data(+0x410) + 22*index + 20`.
- The selected value's first byte 2 writes only byte 2 at output `+24`.
  Otherwise the two value bytes are copied unchanged. Successful output words
  `+0/+8/+16` hold name length, pointer and length. Name storage transfers to the
  result; all post-clone misses free it when nonempty. There is no source mutation.

## Inferences, assumptions and helper boundary

`Option<Row>`, `name`, `Ring`, `Tree` and nullable two-byte `value` are inferred
names. First-byte 2 is a native niche; no human meaning is assigned to the other
bytes or the field at `+0x378`. This packet deliberately does not invent JSON
keys. Input names are treated as bytes; text validity belongs to the caller.

The Rust `Lookup` enum replaces native map tags/pointers with safe references.
The tree input is the helper-resolved cell; the ring input is the helper-resolved
optional rank. Therefore map search/order correctness is **not** tested here.
Valid ring invariants (head below capacity, length at most capacity, sufficient
initialized storage) are preconditions. Invalid pointers/headers are outside the
native Rust validity contract; the safe mapper may panic instead of matching
undefined behavior. Wrapping rank-plus-head and one capacity subtraction mirror
the target, but overflowing/corrupt rings are not accepted input claims.

The interpreter models allocator, memcpy and free and verifies live allocation
ownership for success/miss. Lookup stubs check the actual 20-byte key and helper
arguments. They return fixture tree cells/ranks. No native map helper is run.
Allocation failure and unwind cleanup are visible in raw code but not dynamically
covered; neither OOM behavior nor exception ABI equivalence is claimed.

## Validation and actual comparisons

`results.json` and `replay.log` record 720 target-interpreted/Rust matches, three
Rust tests, eight rejected instruction corruptions and four rejected Rust mutants.
Fixtures include exact sentinel and adjacent/high markers; absent and empty-tree
paths; failed searches; rank equal to length; no-wrap, exact-wrap and capacity-one
rings; empty, one-byte and longer UTF-8/raw names; and null versus preserved value
bytes. Rust tests separately establish independent ownership of the name.
`comparisons.json` retains representative inputs, actual interpreted results and
allocation/free/helper traces; the full deterministic corpus is in `replay.py`.
Mutations change branch predicates, rank boundary, wrap predicate, or the null
store. Rejection may be an output difference or a checked interpreter violation;
these controls do not establish an independent proof of interpreter correctness.

Optimized Rust function: **368 bytes**; target full FDE: **488 bytes**. The raw
bodies differ. No normalization, padding, truncation or transplanted bytes are
used. Two Rust builds produce equal function bytes. Source layout, calls,
relocations, allocator implementation, vtables and whole-ELF identity remain open.
There is no aligned-byte or numerical completion credit and no gate change.

`make doctor`, `make verify`, and `make reproduce` passed on this snapshot.
This packet is not repository tooling or integration, so no unrelated build is
claimed. Final manifest/whitespace outcomes are in `checks.txt`.

Next question: recover the two lookup helpers for this 22-byte value map and
then the collector/sorter and serializer, before proposing query integration.
