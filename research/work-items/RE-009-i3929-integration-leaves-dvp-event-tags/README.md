# RE-009 #3929: checkpoint event-field publication to the root leaf

Storage / ABCI, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b2ebe0cd1`; final main inspected through `8bef929f3`.
Static observations and independently authored MIT Rust; no target execution.

## New result and overlap correction

The successful named-map decoder now has a checked handoff from field names
`e` / `event_type` to the exact payload byte used by the root visitor. It requires
this field and rejects duplicates **before invoking the value decoder**. It
publishes the decoded variant at payload +0x38; the containing dvp reader tests
that same byte against error niche 6 before continuing.

The initial commit `4f9d67657` overlapped earlier worker48 event-kind work that
arrived in its final fetch. It must receive no new leaf-identity credit. The
follow-up deliberately resolves the separate **decoder publication** gap.
Existing event-kind and complete-subtree commits `8c14a9976` / `6853a7ce2`
already establish the root stream, timestamp composition and absent-child
reduction. Supporting root/writer observations remain here as freshly checked
joins, not new function coverage or renewed composition credit.

The known leaf is [8,2,0,1,2,0], concatenating LE64(variant) in logical deque
order. The six variants are Deposit (0), InvalidatedWithdrawal (1),
RequestedWithdrawal (2), FinalizedWithdrawal (3), FinalizedValidatorSetUpdate
(4), RequestedValidatorSetUpdateEvent (5). Empty input leaves it unvisited.
This result establishes how successful checkpoint field decoding supplies the
variant, rather than inferring memory representation from serializer names.

## Native proof

Original ELF VAs, actual indexed FDE bounds; no rebasing or normalization masks.
`decoder-native.json` / `decoder-observations.txt` retain 12 bounded ranges,
four tables, eight call edges and three complete dependency-body digests.
The complete key matcher and enum wrapper are retained; the containing record
and collection readers are selected windows, not claimed complete functions.

- Existing Bridge2 reader `0x19c7de0` calls collection reader `0x1b463b0`
  at `0x19c8d7f` / `0x19c9ae7`. That reader calls the known EthEventId reader
  `0x1b18ec0` at `0x1b46d6f`, with result storage at stack +0x1e0.
- Key matcher `0x1808530..0x180874c` accepts `e` and `event_type` as field
  index 2. Replay checks the length/short-key tables, ten literal-byte
  comparisons for the alias and success result 9/2. The map reader calls it
  at `0x1b195e7`, preserves the field index across register restoration, and
  table `0x56cdd4` sends index 2 to `0x1b1926b`.
- R13B initially contains 6 (absent). At `0x1b1926b` the event arm compares
  it with 6 before calling the value decoder. A present value branches to
  `0x1b1a8db`, referencing `duplicate field` and key `e`. Thus `e` plus
  `event_type` is a duplicate even if both values agree.
- `0x1b1927b` calls `0x17b2160..0x17b2384`. This wrapper calls name host
  `0x1a8b7e0`, whose byte/string visitors are `0x28641d0/0x2864d00`.
  Their established semantics are dependencies from bridge-event-identifier,
  bridge-ownership-msgpack-hosts and bridge-ownership-unit-envelope. Replay
  freshly pins all three complete body hashes and direct call operands.
  The six wrapper success arms publish words `9 | (n << 8)`; the record
  reader tests status 9 and loads variant byte +1 into R13B.
- Map completion tests R13B against 6 and enters `missing field` with key `e`
  at `0x1b19fa6` when absent. On successful record publication, `0x1b1a247`
  stores R13B at output +0x38. At `0x1b46d74` the collection reader loads
  stack +0x218, exactly result +0x38, and branches away on niche 6.
  The complete later tuple/deque insertion path is not claimed.
- Root setup `0x44e7f49` selects payload +0x38 for child 2, descriptor
  `0x648cec8`, whose visit/construct relocations reach `0x44e7a70` and
  `0x43d1400`. The constructor creates one absent child. The visitor reads
  the byte and table `0x7d018c` stages matching qwords 0..5; slot `0x64df538`
  reaches LE64 appender `0x14199b0`. These supporting facts are rechecked in
  `native.json` / `observations.txt` (14 ranges, 1,884 bytes).
- The supporting owned-buffer serializer arm `0x5305f8a -> 0x5afc290`
  reads the same payload byte, emits key `e`, and table `0x93d2c0` selects
  the exact six names/lengths. This supplements the prior packet's generic
  serializer arm, but is not the new decoder claim.

Review included the scope/task documents, empty catalogue seeds, registered
root visitor model, prior worker48 branches, dvp-fold/event-kind/complete-subtree,
alt-bridge-records and the three decoder dependency packets above. The latter
establish schema, name matching and unit wrappers, but not this selected map
field-to-memory-publication chain. No registry or prior packet was changed.

## Independent implementation and checks

`project.rs::event_field` implements the isolated event-field arm with an
explicit enum-decoder callback: exact aliases, duplicate-before-callback,
error propagation and retained event state. `publish_event` models only the
successful byte store once all other required fields have succeeded. Tests
observe this helper separately after each field case; they do not claim the
native caller publishes a success record after an error. Other fields and
native result/ownership ABI remain outside these safe helpers.

`named_events` and `ring` provide supporting cross-representation preimages,
not an RMP parser. Corrupt synthetic header/enum rejection is the projection's
input contract, not a native admission claim. `None` means unvisited; no empty
leaf hash is invented. `engine.rs`, local formats and gates are unchanged.

From repository root, offline and without arguments:

```sh
python3 -B research/work-items/RE-009-i3929-integration-leaves-dvp-event-tags/replay.py
```

Replay derives paths from its own location and also passes from
`work/next-nine-48`. Only ignored work/ receives build outputs. Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33, rustc 1.95.0 (`59807616e`), edition 2024,
serial opt-level 0 and 2 builds; GNU objdump 2.42 for exploratory inspection.
`dependencies.json` pins the static readers; `MANIFEST.sha256` pins this packet.
`--capture` generates observations; ordinary replay checks them without edits.

`offline-log.txt`: 3,714 comparisons at each optimization level, including 441
event-field cases (seven prior states, nine keys, six values plus error), every
variant sequence through length four, capacities 0..12/all valid heads/counts,
poisoned non-event bytes, invalid/dead storage and duplicates. Eight compiled
mutants are rejected: ordinal reversal, endianness, source offset, physical
order, absent/empty substitution, lost alias, accepted duplicate and wrong
publication offset. The physical-order mutant's warning is retained. There
are also 597 supporting snapshot corruption controls; these test integrity,
not semantics. All fixtures are synthetic, not captured target outputs.

`make -j2 doctor verify`, `make -j2 reproduce`, packet manifest checks and
`git diff --check` passed; final validation logs remain in `work/next-nine-48`.
Doctor reports exact rebuilding is not ready. Full suite/catalogue belong to
coordinator. An initial second fetch hit a shallow lock; the original fetch
completed and the lock was left untouched. Final fetch succeeded.

## Limits and next question

Assumes valid materialized storage, established name-decoder success 0..5,
other required fields successful, and successful tree allocation/appending.
No whole-reader equivalence, full checkpoint admission, native error ABI,
unwind/allocator closure or real H/H+1 root parity is established. This closes
a field/call/data identity gap, not full identity. The engine still lacks
materialized target Bridge2 state, so replacing its sample leaf is unwarranted.
Next: trace the checked successful payload through tuple/deque insertion and
compare the existing complete dvp subtree from decoded checkpoint data.
