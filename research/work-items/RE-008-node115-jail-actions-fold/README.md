# RE-008 | Fold that signs one `CSignerAction::VoteJail` per row, 0x294af20

- Component: consensus (its only caller is the collector 0x2378130, called from 0x2e098e0). Issue: #3926.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

## Result

The complete function 0x294af20..0x294b127 (519 bytes) equals a function that rustc 1.95.0 emits for the harness: 496 bytes are equal
without masking, the other 23 lie inside the six relocation fields. The unwind program and the exception table are equal. It is
`Map<slice::Iter<Row>, F>::fold` as used by `Vec::extend_trusted`.

## Observed

* Rows are 40 bytes; only their first 20 bytes are read.
* For each row the closure builds an action with the word 0xc2 (tag), a byte 2 (variant), the 20 bytes and 12 bytes read through a captured
  reference, then calls the timestamp source 0x15064f0 and afterwards the function 0x38d9c60 with a parameter block: the timestamp as a present
  optional word, the action of 0xf0 bytes, a captured reference passed on as it is, an absent 20-byte option and one byte read through a third capture.
* The result of 360 bytes is written at the end of the vector and the length is stored once, after the loop.
* If the timestamp source unwinds, the action is dropped through 0x38f74f0.

## Inferred

* The action is `CSignerAction::VoteJail { signer, jail_until }`: src/action-wire gives the canonical tag 0xc2 to `CSignerAction`, whose third arm (byte 2)
  is `voteJail` with an address and a time (RE-005-i3912-csigner-time, RE-005-i3912-csigner-pretty). The other names (until, nonce, wallet, vault, mainnet) are guesses. The 12 captured bytes are copied in a day/seconds/nanoseconds shape.
* The timestamp and the call sit in a helper that takes a generic `Into<Action>` and passes its values on to a second function with separate
  arguments. With the parameter block built directly in the first helper the same length results, but 53 bytes differ (registers and store order).

## Operands

| Field | #115 | Harness |
| --- | --- | --- |
| +0x11b | 0x15064f0 (531 bytes), registered as the next unique millisecond timestamp | stand-in `next_nonce`, another body (70 bytes) |
| +0x184 | 0x38d9c60 (636 bytes), not registered; RE-012-i11358-send-signed-action and RE-005-node115-rmp-signable-chain-top describe it as the action signer | stand-in `sign`, another body (236 bytes) |
| +0x195 | memcpy | memcpy |
| +0x1e0 | 0x38f74f0, registered as drop glue of the action type (4,108 bytes) | drop glue of the stand-in action (60 bytes) |
| +0x1e8 | 0x1680cab `panic_in_cleanup` | the same |
| +0x203 | 0x63f0a50 `_Unwind_Resume` | the same |

The stand-in action has the size, the tag word and the position of the used variant; its other variants are placeholders that only make it own memory.

## Build

`harness/Cargo.toml`, release profile (opt-level 3, overflow checks, thin LTO), 16 codegen units, v0 symbol names. `harness/jem` declares the calls of
tikv-jemallocator without the C library, because the objects are compared and never linked.
4 units give the same function. At 1 or 2 units the harness has no fold of its own, because it is compiled into its caller. If the action is converted after the
timestamp call instead of before it, the function has 448 bytes.

## Check

```sh
python3 -B research/work-items/RE-008-node115-jail-actions-fold/verify.py --rebuild --controls
python3 -B tools/run_tests.py --only tests/test_jail_actions_fold_115.py
```

`verify.py` alone replays the stored body; `offline.log` is the output of the first command. The controls change an opcode, a field, a binding, the
unwind program and the exception table, and shorten the body; each must be rejected.
