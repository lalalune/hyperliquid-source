# RE-007 #3920: number text of a VoteGlobalAction

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Address | Bytes | Raw-equal | Relocation fields | Differing outside them |
| --- | --- | --- | --- | --- |
| `0x25d5950` | 599 | 571 | 7 (28 bytes) | 0 |
| `0x50bb630` | 599 | 571 | 7 (28 bytes) | 0 |

Both functions have the same source. `0x28cd7a0` calls the first four times; `0x538cd30` and `0x5397b50` each call the second
four times. These are the three handlers of VoteGlobalAction.

## Behaviour

The function takes a text by value and gives it back in `Result<String, Error>`:

- more than 100 bytes: error `0x158`;
- the text is a decimal whose `f64` is below zero: error `0x154`;
- anything else, also text that is no number: the unchanged text. The error of the parser is released, and `-0` passes.

RE-011-i3917-bridge-switch-votes found the same three outcomes by emulation. New here is the source.

## Source shape

`src/ext.rs` has the check in a module of its own, `check_number(&str) -> Result<(), Error>`, and the caller
`number_text(String)` in another. They land in different codegen units, and thin LTO inlines the check into the caller. With both
in one unit, or with the check written into the caller, the length or the register use differs from #115. That the original is
split this way is an inference from the equal code; names are ours.

The recipe builds `dec`, `ext` and `app` with 256 codegen units. An independent check found the same bytes with 16.

## Operands

All seven destinations were read from the node and are the same functions at both addresses.

| Operand | Node | Harness |
| --- | --- | --- |
| `_rjem_sdallocx`, twice | `0x635de30` | same symbol |
| decimal parser | `0x43099f0`, registered window | stand-in body with the same signature |
| `Decimal::to_f64` | `0x5c44b40`, registered window (rust_decimal 1.36.0) | stand-in body with the same signature |
| release of the error, twice | `0x42320d0`, registered window | release of a stand-in `Error`: 112 bytes, 16-bit tag, tags `0xaf`, `0x154`, `0x158` and `0x1a2` for `Ok` as in the node; its other payloads are invented, so its body differs |
| `_Unwind_Resume` | `0x63f0a50` | same symbol |

The bodies of the stand-ins are not compared and not credited. No target bytes are in the source or in `bodies.bin`.

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3920-vote-number-text/check.py             # stored bodies against the node, with corruption controls
python3 -B research/work-items/RE-007-i3920-vote-number-text/check.py --rebuild   # rustc 1.95.0 with the x86_64-unknown-linux-gnu target; offline
```

Nothing is linked or run. `offline.log` is the output of the second command. No progress gate changes.
