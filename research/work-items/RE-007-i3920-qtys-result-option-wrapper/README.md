# RE-007 #3920 · Result-to-Option wrapper of an l1/qtys function

What source explains the 209-byte FDE `0x2a882a0..0x2a88371` of node #115
(`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)?
The [probe](probe/src/main.rs) is new MIT code built with Rust 1.95.0, ThinLTO,
16 codegen units and overflow checks. No captured program ran.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log) holds the raw output of two clean builds, the committed-evidence check and the registry check. The packet test is `tests/test_qtys_result_option_wrapper_115.py`.
- Proof of change: the complete FDE equals the probe function `qtys::wrapper` outside its 2 relocation fields (202 of 209 bytes equal raw, the rest in the call fields). All 201 one-bit changes outside the fields are rejected.
- Runtime logs: [offline.log](offline.log)

```sh
python3 research/work-items/RE-007-i3920-qtys-result-option-wrapper/verify.py
python3 research/work-items/RE-007-i3920-qtys-result-option-wrapper/verify.py --rebuild
```

## What the body does

It forwards its eight arguments (six in registers, a 16-byte value and an
8-byte value on the stack) to `0x2a83ef0` and receives a 0x70-byte
`Result<u64, L1Error>`. Tag 0x1a2 is `Ok`, which returns `Some(value)`.
Otherwise it moves the error into a second slot, calls the out-of-line drop
`0x2aae850` and returns `None`. In source:

```rust
match inner(a, b, c, d, e, f, g, h) { Ok(v) => Some(v), Err(e) => { drop(e); None } }
```

`.ok()` gives a different body: it drops the error in place, without the
0x70-byte move.

## Ownership

`0x2a83ef0` holds the `l1/qtys/mod.rs` panic location, see
[RE-001 loc edge](../RE-001-node115-loc-edge-2a84854/README.md). This wrapper
follows it in the same address region. `research/components.json` assigns
`l1/qtys/*` to `assets`. The callers `0x2c343b0` and `0x2c74e40` are action
handlers. That makes the attribution an inference from the callee and from
placement, not from a location in this body.

## Limits

`L1Error` is the stand-in of
[RE-007 vote-event](../RE-007-node115-dex-registry-vote-event/probe/support/src/lib.rs)
with extra droppable variants. The node drop is shared by many functions, and
the `sinkN` functions in the probe add drop sites so the drop stays out of line
as it does in the node. They are not claimed to exist. Argument types are
placeholders of the same size and passing class. The inner function, the drop
and the callers earn no credit here.
