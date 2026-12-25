# The linked L1 hash of a state, timed and logged: 0x457cf60

- Component: abci; dependencies: none. Issue: #3923.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Claim status: observation for bytes, unwind data, destinations and log text; type and function names are a model.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

Question: [earlier work](../RE-008-l1-hash-input-115/) read `BLAKE3(BLAKE3(bytes) || digest32)` from selected instructions of
0x457cf60 and left the log part unmapped. Does this explain the whole function, and what does the log line print?

## Result

The complete function 0x457cf60..0x457d46f (1,295 bytes) equals the function that rustc 1.95.0 emits from
[main.rs](harness/src/main.rs), outside its 37 relocation fields. 1,148 bytes are equal without masking. The unwind program and the
exception table are equal.

1. The clock starts.
2. A list of two digests is built: `BLAKE3(state bytes)`, then the 32 bytes behind the third captured field (the app hash).
3. The result is unkeyed BLAKE3 over the two digests in this order, 32 bytes each. No length or tag goes in, and not
   the separate height value (a height inside the state bytes is hashed with them).
4. The clock stops. An infinite time would be shown as 0.
5. One warning is printed on every call, with this text:

```text
<UTC time> WARN >>> <program> @@ computed l1 hash: <L1Hash>
<list of the two input digests> @@ [height: <height>] @ [elapsed: <time>]
```

* Earlier packets did not map the second line. It shows both inputs of the outer hash, so a log is enough to tell whether two
  nodes differ in the state bytes or in the app hash.
* The height is used only for the log.
* The message, height and time are each cut at 10,000 bytes.
* The function has no error result. It can only unwind, from the log part, and then frees the time format's text.

This agrees with the function in [abci_hash.rs](../../../src/node115-abci/src/abci_hash.rs) that cites 0x457cf60.

## Operands

`cases.json` binds each symbol to one node address and `records.json` lists every field. Fourteen of the called or referenced functions
are also equal to what this harness compiles: BLAKE3 detect, update and finalize, `Timespec::now` and `sub_timespec`,
`Once::call`, `_print`, the time format's display, three `LimitedDisplay` functions, the text display, `L1Hash::fmt` (0x4545400)
and the list's formatter (0x4234460). `Utc::now` is not (264 bytes built, 261 in the node); it is bound by its place. The BLAKE3
start value at 0x457ae0 is bound by address, and the test compares its content.

## Build notes

* The two BLAKE3 helpers are in a crate of their own (`digest`), which ThinLTO inlines late. With one codegen unit the function
  has 1,214 bytes.
* The outer hasher belongs to the function itself: its stack slot stays in use until the end. In a helper it would share the
  slot with the log's values, and the frame would be 0x60 bytes smaller.
* These do not show how the node's crates are divided. Whether the loop over the list is in the helper crate or in the function
  is not decided: both forms give the same bytes.

## Controls

* `verify.py --controls`: 8 corrupted inputs are rejected.
* `source_controls.py`: seven changed harnesses are not equal (app hash first, state not hashed on its own, clock stopped after
  the log line, digest not copied before the update, keyed derivation, height without the length limit, one codegen unit).

## Limits

* What the caller passes as state bytes, app hash and height is the subject of other packets.
* The display of one digest is a stand-in in the harness.

## Reproduce

```sh
P=research/work-items/RE-009-i3923-l1-linked-digest-115
python3 -B $P/verify.py --rebuild --controls
python3 -B $P/source_controls.py
python3 tools/run_tests.py --only tests/test_i3923_l1_linked_digest_115.py
```

The builds are offline and need the ten packages of [Cargo.lock](harness/Cargo.lock) in the local cargo cache, among them blake3
1.7.0 and chrono 0.4.38. All ten checksums also stand in other lock files of this repository. `verify.py` is the comparison program
of RE-009-node115-abci-pending-steps, unchanged. [offline.log](offline.log) is the output of the first two commands.
