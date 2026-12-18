# RE-001-node115-raw-signature-tracker-owner: the `name`, `hsc`, `i` writers serialize RawSignatureTracker

- Component ID: l1-shared (issue #11362; windows were filed under consensus, abci and bridge)
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: ownership, proved as far as the table below says. No new byte comparison. No gate is requested.
- Scope: 60 functions (36,345 bytes) that write a struct with exactly the fields `name`, `hsc` and `i`. All 60 are now registered, all under l1-shared.
  This packet moved 25 of them: 20 from abci (two of them, `0x3685130` and `0x3686090`, exact copies registered under abci by RE-001-node115-exact-copy-registration) and 5 from bridge.
  The other 32 had been moved from consensus by RE-008-node115-consensus-owner-corrections, which calls the type "VoteTrackerInner" and leaves its file open; this
  packet settles it as `RawSignatureTracker` of `l1/src/raw_signature_tracker.rs`. Ids, extents, sources and evidence did not change.

[RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md) inferred the type from the field names alone. This packet tests that with the code that uses the same field.

## Result

The binary holds three copies of the serializers. Each copy has 10 MessagePack and 10 JSON writers: one per format for each of ten
tracker fields. `links.py` checks that every copy and format covers exactly these ten:

| Field | Writers | How the writer is tied to the field | Method of `l1/src/raw_signature_tracker.rs` that gets the same field |
| --- | ---: | --- | --- |
| Bridge2 +0x18 | 6 | struct offset | `0x368d380`, from `0x44d6400` |
| Bridge2 +0x80 | 6 | struct offset | `0x368acd0`, from `0x44d7210` |
| Bridge2 +0xb8 | 6 | struct offset | `0x368c5b0`, from `0x44d7b10` (cites `l1/src/bridge2.rs`) |
| Bridge2 +0xf0 | 6 | struct offset | `0x368e2e0`, from `0x44d69f0` |
| Bridge2 +0x128 | 6 | struct offset | `0x368b9d0`, from `0x44d7f10` (cites `l1/src/bridge2.rs`) |
| CStaking +0x98 | 6 | struct offset | `0x368fa30`, from `0x3c3c260` (cites `l1/src/c_staking/jailing.rs`) |
| Exchange +0x3d40 | 6 | struct offset | `0x5378220`, from `0x54cd440` (cites `l1/src/exchange/impl_global.rs`) |
| Exchange +0x3d98, +0x3e50 (HashSignatureTracker, inner field at 0) | 12 | struct offset of the outer tracker | `0x537aa60`, `0x537b870`, from `0x5afadd0`, `0x5afa7f0` (both cite `l1/src/abci/hash_signature_tracker.rs`) |
| ActionTracker | 6 | elimination | none found |

Seven methods and the serializers receive the same field of the same struct, so the writers of those 42 functions write the type whose
methods are in that file. Each `(function, address, instruction)` of that chain is checked by `links.py`.

The other 18 rest on less:

- The 12 HashSignatureTracker writers: the methods and the writers both get offset 0 of a HashSignatureTracker. Which of the two Exchange fields goes with which method was not shown.
- The 6 ActionTracker writers are what remains after the other nine fields. Three facts agree. ActionTracker has one
  `struct RawSignatureTracker with 3 elements` reader per copy and format; nine of the 18 have the same masked code as a linked writer (`0x28a7090`);
  and the decoders give the holder chain `Exchange` -> `ValidatorL1VoteTracker` -> `ActionTracker` (5 of 8 ActionTracker decoders are called
  from a ValidatorL1VoteTracker decoder, 5 of 8 ValidatorL1VoteTracker decoders from an Exchange decoder; the others are called from their own
  type's helpers). The Exchange field is `validator_l1_vote_tracker`, which is the context RE-008-node115-vote-tracker-rmp-serialize gives
  for the same writers. That is a field of l1 state, so it does not make the writers consensus code.

The readers give the type name directly: 50 decoders name `RawSignatureTracker`, and their callers name Bridge2 (5 fields), HashSignatureTracker (2), ActionTracker, CStaking and
Exchange (1 each). That is the same ten. JSON has readers in two of the three copies.

## Corrections

- The three 624-byte writers `0x28a6bf0`, `0x3684050`, `0x53706e0`, unregistered when this packet first landed, were then registered
  under consensus by RE-008-node115-vote-tracker-rmp-serialize, together with the three 903-byte ones. All six now have l1-shared as
  their component, with a RawSignatureTracker label; their old owner and label are in `../RE-001-node115-function-owners/moved-windows.tsv`.
  The RE-008 packet keeps its own records, which take the component from its `targets.json`. Its HardQuorumPolicy and
  UniqueKeyState encoders are not touched.
- `0x368a570` was listed as citing the source file. It does not; it is called with Bridge2 +0xf0 from `0x44d7f10`. Ten functions cite the file, all at line 231.
- Old labels call the type "VoteTracker", "VoteTrackerInner" or "VoteTrackerK2". The binary has a `tuple struct VoteTracker`, which is another type: a tuple struct has no field names. The other two names do not occur. The labels keep them after the new prefix.

## Not shown

- What the generic key and row types are called. The writers differ in row size, so there is more than one instantiation.
- Whether more writers of the type exist that load no key string. `links.py` finds writers by the strings `name`, `hsc`, `i` they load.
  RE-008-node115-vote-tracker-rmp-serialize matched three 903-byte MessagePack (Vec) encoders, `0x28a8660`, `0x36855e0`, `0x5370ba0`,
  whose harness keys are `name`, `hsc`, `i`, and whose callers are the ActionTracker writers of the same chain. They are not in
  `writers.tsv`, but they are moved to l1-shared with the three 624-byte ones (below).

## Files and reproduction

`writers.tsv` has one row per function: size, format, copy, holder, field offset and basis. Python 3 with capstone 5.0.7; the binary is read as data and never run.

```sh
python3 research/work-items/RE-001-node115-raw-signature-tracker-owner/links.py --check
python3 -m pytest -q tests/test_raw_signature_tracker_owner_115.py
```

The first run decodes all functions (about two minutes) into the ignored `work/` folder. The windows as they were before the move are in `../RE-001-node115-function-owners/moved-windows.tsv`.
