# RE-009 #3929: DVS checkpoint field writer and root-field names

Component: storage / abci. Target Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `120f09890`. Static analysis and independent MIT Rust; no target execution.

## New result

`writer.rs::serialize` reconstructs the complete field-selection, ordering,
header-count and error-propagation logic of `0x5afe160..0x5afe315` (437 bytes).
Its explicit `Sink` interface represents the existing called codecs; it is not
an implementation of those codecs or a new checkpoint format. The direct edge
`0x52afe8a -> 0x5afe160` is in the DVS checkpoint collection writer. This was
an unresolved high-address callee of the previous round's `0x52afae0` writer.
The already covered tree iterator `0x51356d0` was excluded.

The new field-name join resolves previously anonymous root preimages:

| Native value offset | Checkpoint field | Checkpoint omission | Root path (within full state) |
| --- | --- | --- | --- |
| +16, packed Time | `ms` | Entire date dword is zero | `[8,4,1,0]`: optional-Time subtree |
| +0, u64 | `nv` | Qword is zero | `[8,4,1,1]`: unconditionally appended LE64 |
| +8, u64 | `ne` | Qword is zero | `[8,4,1,2]`: unconditionally appended LE64 |

All three fields are visited in this table's order, not memory-offset order.
The header count is the number of retained fields. Serializer mode 0 selects
an array; nonzero selects a map. Keys are emitted only for mode exactly 1.
Modes 2/255 are instruction-level boundary controls, not supported serializer
configurations. A present `ms` invokes newtype `Time` with length 4 and the
packed payload at +16; it is not serialized as the optional root tag. The root
still includes zero `nv`/`ne` values even when checkpoint serialization omits
them. Thus checkpoint bytes cannot be substituted for root leaf preimages.
No expansion of the abbreviations or decoder-default claim is made.

Primitive header/key/uint failures become InvalidValueWrite with both error
words preserved. A Time serializer failure is propagated intact. Every failed
callback terminates the helper before later fields. Success has native niche
`0x8000000000000004`; primitive failure has niche `0x8000000000000000`.
The safe Rust API models these outcomes as Result and does not claim native ABI.

## Evidence and caller/dependency boundaries

`native.json` retains original ELF virtual addresses, bytes and actual FDE
bounds; `observations.txt` retains byte-bearing Capstone disassembly without
trailing spaces. The whole new helper is decoded, including every error path,
and all its local branch destinations are checked. No normalization masks.

- Bridge2 named writer at `0x5afbbd2..0x5afbc02` passes `dvs` and field +0x180
  to `0x4da96b0`; that wrapper calls `0x52afae0` at `0x4da977d`.
- The collection's ring arm advances 56 bytes and selects value +24. The
  selected call site passes that value to `0x5afe160`. Root caller
  `0x44e70fb..0x44e7116` uses the same Bridge2 offset and the descriptor whose
  relocation reaches `0x3c589e0`; its value descriptor reaches `0x44e9bc0`.
  That complete visitor uses offsets +16, +0, +8 and the optional-Time/qword
  descriptors. These are supporting joins, not new coverage of old helpers.
- Literal operands resolve to `ms`, `nv`, `ne` at `0x93eb00/02/04` and `Time`
  at `0x459f78`. Header calls reach `0x57ce100`/`0x57ceba0`, key calls reach
  `0x57cf860`, and unsigned values reach `0x57d00b0`. All direct targets are
  checked FDE starts; prior RMP packets establish these codec identities.
- Complete newtype dispatcher `0x52fd6d0` is retained. Length 4 cannot select
  its length-10 `_ExtStruct` special case; it reaches `0x5307510`. Formatting
  and wire encoding beyond that edge remain outside this reconstruction.

Prior coverage inspected: current scope/tasks/catalogue seed-candidates (empty),
`git log --all`, bridge-scalars/dvp-fold packets, prior worker48 commit
`39a9736b0`, RE-007 nested-key iterator, and existing RMP codec packets.
No semantic implementation or registered comparison for `0x5afe160` was found.
The earlier DVS subtree packet is pending on its preserved branch; this packet
neither modifies nor requires its files. The root-path context comes from that
prior work; the native field-name joins here are freshly checked.

## Replay and verification

From repository root, offline, no arguments, no tracked-file writes:

```sh
python3 -B research/work-items/RE-009-i3929-integration-leaves-dvs-field-writer/replay.py
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc 1.95.0. GNU objdump 2.42
was used for initial inspection. Replay uses existing tools' ELF readers and
rustc directly, no new dependencies. Serial builds use opt-level 0 and 2,
edition 2024; outputs go under ignored `work/round8-48/dvs-field-writer`.
Optional `--capture` is only for initial observation capture, not normal replay.

Actual `offline-log.txt`: 9 FDE-contained ranges, 12 direct edges, 5 root
relocations, all 437 one-bit body controls, and 20,746 Rust/Python callback
comparisons at each optimization level. Cases cover all omission combinations,
uint width boundaries through u64::MAX, full-date-dword presence, absent payload
and padding poison, every callback failure position, and failure past the last
callback. Five freshly compiled source mutants (counter offset, truncated date,
wrong key-mode predicate, fixed count, ignored Time error) are rejected.
The oracle specifies events from inspected branches; it is not captured target
output. Body corruption controls validate evidence integrity, not semantics.
Fresh builds establish source reproducibility, not native-byte equivalence.

`make -j2 doctor verify` and `make -j2 reproduce` passed; logs remain under
`work/round8-48`. Doctor reports analysis_ready=true, exact_rebuild_ready=false.
Full suite/catalogue work remains with the coordinator. No gates changed.

## Remaining gaps

Assumes immutable, valid materialized value storage and the established codec
callback contracts. Native allocator/unwind behavior, machine-code identity,
Time wire formatting, checkpoint decoding/defaults, the DVS tree/root join,
real H/H+1 replay and full state-root parity are not established here.
`engine.rs` has no materialized target DVS state, so inserting this helper into
its sample leaf would alter local roots without native parity. It is unchanged.
Next bounded task: recover the `Time` codec at `0x5307510` and the matching
DVS value decoder, then join checkpoint omissions to restored root preimages.
