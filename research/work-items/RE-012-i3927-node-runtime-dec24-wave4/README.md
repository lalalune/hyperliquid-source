# RE-012 #3927, dec24 wave 4: drop glue of the future that opens and then serves a connection (2 FDEs, 2,540 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component `node-runtime`, inventory set C. No gate changes. The captured binary is parsed, never run.
- Result: every byte outside the relocation fields is equal over the complete `.eh_frame` FDE at each address.

| Key | #115 starts | Bytes | Compiled function |
| --- | --- | ---: | --- |
| `dial` | `0x2abdf30`, `0x2ca1ca0` | 1,270 | drop glue of an async fn future with four suspend points |

This is drop glue, tagged `rust-core` as in RE-001. It is not first-party credit.

## Observed

- State +0x9f8, jump table `0x603d48` in the first copy. State 0 frees the optional String at +0.
- State 3 awaits a future at +0xa10 with two nested states (+0xba5, +0xb98) and leaf +0xa60 (`0x2ab0370`). State 5 awaits
  the same kind of future at +0xa40, next to an optional record at +0xa10 (String, Arc +0xa30).
- State 4 awaits the wave 2 `open` future at +0xa10 (`0x2abd370` / `0x2ca1210`).
- State 6 awaits a large future at +0xa40 (`0x2ac4e20`) and holds a pair at +0xa18 (`0x2ac6c80`).
- Locals under flags +0x9fb to +0xa01, dropped in this order: the optional record, three {String, Arc} tables at +0x978,
  an Arc at +0x970, a value at +0x8f8, a socket at +0x98, an Arc at +0x90 and an optional String at +0x40. Between them,
  values at +0x8d8 and +0xc0 are dropped without a flag.
- The socket has the shape of tokio's PollEvented: its own drop (`0x26eace0`), then `close` unless the descriptor is
  -1, then the registration (`0x2abbe70`, registered as the tokio Registration drop).
- State 3 enters the shared cleanup after the test of the socket flag, at the store that clears it. Of the forms tried,
  only a first wait inside the initialiser of the socket variable reproduces that entry point.

## Inferred, not established

- All names are ours, including `dial`. Leaves are opaque stand-ins of the right size, so the match shows offsets, drop
  order, flags and niches, not the real field types.
- Nine locals that never reach a suspend point leave only a cleared flag byte. They are modelled as Strings; their
  types and contents are unknown.
- That the leaf `0x2ab0370` is a retry wait follows its registered label, not this match.

## Checks

`verify.py` checks the target digest, that each window is one complete FDE, equality outside relocation fields, that
each direct call lands on an FDE start or in the PLT, that referents and destinations correspond one to one, and the
address of `_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty
`CARGO_HOME`, and requires the committed bodies. It also compares the unwind records; the verdicts are in
[offline.log](offline.log). `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six
structural corruptions per window.

`bodies.bin` keeps relocation fields zero. Their destinations in `records.json` are decoded from #115 operands, so
they are observations, not output of the build. The harness has no dependency outside this packet. It repeats the
`open` model of wave 2, whose windows stay registered there.

    python3 research/work-items/RE-012-i3927-node-runtime-dec24-wave4/verify.py --rebuild --self-test
    python3 -m unittest tests.test_node_runtime_i3927_dec24_wave4_115
