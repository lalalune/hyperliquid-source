# Eighth pending-height retain step of ABCI, 0x57d3eb0

- Component: abci; dependencies: none. Issue: #3923.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Claim status: observation for bytes, unwind data, constants and destinations; type and field names are a model.
- Static comparison only. Nothing from the node is run and the harness library is never loaded. No gate is requested.

Question: [RE-009-node115-abci-pending-steps](../RE-009-node115-abci-pending-steps/) matched seven copies of the step that
moves pending heights with a quorum to the ready rows, and left 0x57d3eb0 open. What is different in it?

## Result

The complete range 0x57d3eb0..0x57d44cd, 1,565 bytes, equals a function that rustc 1.95.0 emits from the source in
`harness/`, outside its 29 relocation fields (1,471 bytes raw-equal; the fields are not filled in). The unwind program and
exception table are equal.

The step does the same as its seven relatives. The one difference is on the unwind path of the ready vector's growth:

| Ring step | Bytes | Destructor called | Argument |
| --- | ---: | --- | --- |
| 0x57d44d0 | 1,562 | 0x57d8f70, whole 104-byte row | row |
| 0x57d3eb0 | 1,565 | 0x57e5b20, 96-byte payload | row + 8 |

The row is a height followed by the payload, and the height needs no drop. Both destructors were compared earlier in
[RE-009-abci-replay-timers](../RE-009-abci-replay-timers/).

## Operands

`records.json` lists each field with its node address. The table of destinations is that of the replay-timers packet, with
the payload destructor in place of the row destructor. For 0x57d3eb0 the quorum query is 0x53779c0, the growth slot 0x64e5120
and the two later calls 0x5b7a830 (rows) and 0x4dc0330 (map). The verifier compares the constants (60.0 seconds, the largest
date) by content. 0x57f14a0 calls the step twice (call fields at +0x68 and +0xfd).

## Source and build devices

`harness/src/lib.rs` is adapted from [timers.rs](../RE-009-node115-abci-live-timers/timers.rs), which left 22 or 23 bytes
different. Two extra by-value moves, written as `hop`, remove them:

* one for the map before it becomes an iterator. It decides one register choice (`cmove` into RSI);
* one for the digest before it goes into the payload. It decides which of two dead 32-byte stores remains.

The feature `payload_drop` takes the address of the payload destructor, so that it stays a function. The quorum query, the
two conversions, the argument initialiser and vector growth are opaque. These are build devices. They do not show that the
node's source has such moves or such a use of the destructor.

Build: `cargo build --release --offline --locked`, ThinLTO, 16 codegen units, overflow checks, no LLVM options. chrono,
num-traits and autocfg come from the copies in this repository. The lock file names autocfg 1.5.1, the vendored version; it
is only a build-script helper.

## Controls

* Two builds from empty directories give the saved record.
* Without `payload_drop` the harness gives 1,562 bytes: the step 0x57d44d0, not this one.
* Without either move, with `<=` for the budget or `>` for the due time, the body differs. With 61 instead of 60 seconds the
  text is the same and the constant pool is rejected.
* Each of the 1,449 unmasked bytes is flipped in turn and rejected. Extents moved by one byte are rejected.

## Limits

* The opaque callees are bound to addresses, not compared here. The collector 0x5b7a830 is compared in
  [RE-009-i3923-signer-remap-collectors-115](../RE-009-i3923-signer-remap-collectors-115/).
* `Selection`, `Payload` and the field names are descriptive. The value of the 72-byte map rows is not interpreted.

## Reproduce

```sh
P=research/work-items/RE-009-i3923-pending-ring-copy-115
python3 $P/verify.py
python3 $P/verify.py --rebuild work/pending-ring
python3 tools/run_tests.py --only tests/test_i3923_pending_ring_copy_115.py
```
