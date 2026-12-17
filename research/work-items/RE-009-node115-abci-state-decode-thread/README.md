# RE-009 #3923 · the ABCI state decoding thread

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what exactly does the thread that decodes a received ABCI state compute and return?

## Result

16 complete FDE bodies, 12,988 bytes, are relocation-qualified with every relocation field bound.
All are new windows. **Only 0x4d99190 (229 bytes) is first-party code.** The other 15 are std and
core code that four `std::thread::spawn` calls instantiate. They carry a `dependency` tag. No gate
changes.

| Role | #115 bodies | Bytes |
| --- | --- | ---: |
| decoding thread body | 0x4d99190 | 229 |
| its `spawn_unchecked` | 0x2d46f90 0x5613a70 | 2 x 1,918 |
| its entry point | 0x2dd68b0 0x561fcc0 | 2 x 520 |
| drop of its result packet | 0x2deb7e0 0x562c3e0 | 350, 119 |
| drop of its result slot | 0x562ed30 | 235 |
| thread with a string and two words: spawn | 0x5614960 | 1,898 |
| thread with two byte buffers: spawn, entry, closure drop | 0x15b80e0 0x15b8fd0 0x15bb300 | 1,828, 498, 135 |
| thread that never returns: spawn, entry, packet drop, call | 0x2d47710 0x2dd5f80 0x2e04fd0 0x2cf8ef0 | 1,820, 366, 597, 37 |

## Recovered semantics of 0x4d99190

```rust
move || (from_slice(&bytes).map_err(|_| NodeError::AbciStateDeserialize), bytes)
```

- The input is a `Vec<u8>`. rmp-serde 1.3.0 decodes it as MessagePack with a nesting limit of
  32. The default limit of 1,024 is rejected as a control.
- Any decoding error becomes `NodeError::AbciStateDeserialize`, discriminant 0x38. The cause is
  dropped and not logged here.
- The thread gives the input vector back in both cases. The result is a 96-byte tuple, not a
  struct: rustc would move the vector of a struct to the front, and that control is rejected.
- `NodeError` is the type recovered in `RE-012-node115-gossip-error-ownership`, used unchanged.

This confirms by compilation what `RE-012-node115-startup-join-input-sources` and
`RE-015-node115-join-chain-decode` read from the disassembly. The variant name, the tuple and the
discarded cause are added here.

## Observations

- Five vtables tie the spawns to their closure drop and entry point. Closure sizes are 0x40, 0x40,
  0x50, 0x58 and 0x30.
- The thread of 0x2d47710 has result type `!`. Its packet is 0x28 bytes, not the 0x30 of a
  thread that returns nothing. 0x2aeaef0 and 0x2cb6500 start it with one `Arc`.

## Inferences and unknowns

- The decoder 0x4bacee0 is bound as rmp-serde `any_inner` by its position and call shape. Its
  5,239 bytes are not matched. `Exchange` is a stand-in: the probe does not give the state fields.
- The closures of the three other threads are stand-ins with the same layout. The names `upload`,
  `copy` and `forever` are placeholders.
- Inlining depends on what else is compiled in the same unit. The helper functions in
  [engine.rs](probe/engine.rs) and [up.rs](probe/up.rs) are not #115 code. 0x562ed30 needs the
  library in 4 units, the other decoding bodies in 5.
- `callee_body_equal` is false where the probe's callee has another shape than #115, so those calls
  are bound by symbol and address only.
- 0x565bfc0 (250 bytes, the packet's own `Drop`) stays open: the probe lacks one argument.
- LSDA and unwind metadata are not compared.

## Windows without credit

0x5613a70, 0x561fcc0 (2,438 bytes) no longer have a registry window. Each body equals a registered one outside the
relocation fields, but its calls reach other copies of the callees. One source body takes credit for
one set of destinations only (see `RE-001-node115-shared-source-rule-h-census`). The comparison
above stays valid.

## Evidence

- Change types: non-ui
- Proof of change: 16 bodies with no earlier window, compared in [compiled.json](compiled.json).
- Test results: [test_abci_state_decode_thread_115.py](../../../tests/test_abci_state_decode_thread_115.py)
- Runtime logs: [offline.log](offline.log), rustc 1.95.0. No captured code was run.
- Controls, all rejected: another error variant, the default nesting limit, input not returned,
  result in a struct, and a thread that returns.

## Reproduce from repository root

```bash
python3 -B research/work-items/RE-009-node115-abci-state-decode-thread/record.py --out work/state-decode
python3 -B -m unittest tests/test_abci_state_decode_thread_115.py
(cd research/work-items/RE-009-node115-abci-state-decode-thread && sha256sum -c MANIFEST.sha256)
```

Pass --write to regenerate bodies.bin and compiled.json. rmp-serde and serde are built from
`src/node-runtime/vendor` with an empty cargo home.
