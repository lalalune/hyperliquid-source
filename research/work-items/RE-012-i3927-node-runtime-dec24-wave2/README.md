# RE-012 #3927, dec24 wave 2: three async drop shapes and one record drop (6 FDEs, 2,954 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component `node-runtime`, inventory set C. No gate changes. The captured binary is parsed, never run.
- Result: every byte outside the relocation fields is equal over the complete `.eh_frame` FDE at each address.

| Key | #115 starts | Bytes | Codegen units | Compiled function |
| --- | --- | ---: | ---: | --- |
| `retry` | `0x2aa5320`, `0x2c901a0` | 471 | 16 | drop glue of an async fn future: file operation, then a nested timer sleep |
| `open` | `0x2abd370`, `0x2ca1210` | 645 | 16 | drop glue of an async fn future owning an optional group of three named tables |
| `record` | `0x2aa6250` | 437 | 16 | drop glue of a record with four hash tables and an optional failure |
| `fetch` | `0x2abde10` | 285 | 2 | drop glue of an async fn future: `retry`, then a future with two suspend points |

All four are drop glue, tagged `rust-core` as in RE-001. None is first-party credit.

## Observed

- `retry`: state +0xa8. State 3 drops the future at +0xb0 through the wave 1 `join` window of the same copy
  (`0x2ac0140` / `0x2ca3cd0`). State 4 walks two nested states (+0x168, +0x160), releases one of two Arc kinds at +0xf8
  selected by the word at +0xf0, drops the value at +0x100 (`0x2abc7e0` / `0x2ca0790`), and frees the String at +0xc0
  if flag +0xa6 is set. Both paths then free the Strings at +0x60 and +0x48 and release the Arc at +0x28.
- `open`: state +0x1f30. State 0 frees the String at +0 and releases the Arc at +0x40. State 3 drops a nested future
  (state +0xc61, awaitee +0xc68), Arcs +0xc38 and +0xc30, three {String, Arc} tables at +0xbb8, +0xbe0 and +0xc08,
  and the value at +0x48. Flags +0x1f33 to +0x1f37 are cleared.
- `record`: tables at +0x140, +0x188, +0x1b8 and +0x1e8; Strings at +0x28 and +0x40; an optional pointer at +0x78 whose
  first word points to a table that starts with its drop function; an optional value at +0x90 (`0x2ab4880`).
- `fetch`: state +0x71. State 3 drops the `retry` future at +0x78 (`0x2aa5320`). State 4 drops a future with state
  +0xd0 whose awaitees at +0xd8 go to `0x2abdf30` or `0x2abfc90`.
- `fetch` matches with two codegen units. Sixteen units give a 280-byte body equal to the registered twin
  `0x2ca1b80`, which is not claimed here. `retry` differs with two units, so no single setting gives every window.

## Inferred, not established

- All type, field and function names are ours. Leaves are opaque stand-ins of the right size, so the matches show
  offsets, drop order, flags and niches, not the real field types.
- The timer reading of the `retry` leaf comes from its two-variant Arc handle, which has the shape of the tokio
  scheduler handle.
- The unit count is a build knob that reproduces the inlining of each copy, not a claim about the original setting.

## Checks

`verify.py` checks the target digest, that each window is one complete FDE, equality outside relocation fields, that
each direct call lands on an FDE start or in the PLT, that referents and destinations correspond one to one, and the
address of `_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds per unit count, each with an
empty `CARGO_HOME`, and requires the committed bodies. It also compares unwind records: 4 are equal, and the two
`retry` records differ only in object-end padding. `--self-test` rejects one flipped bit at every byte outside the
relocation fields plus six structural corruptions per window. Output: [offline.log](offline.log).

`bodies.bin` keeps relocation fields zero. Their destinations in `records.json` are decoded from #115 operands, so
they are observations, not output of the build. The harness has no dependency outside this packet; the local `dep`
crate holds the Arc payloads so that their slow drop is called through the GOT.

    python3 research/work-items/RE-012-i3927-node-runtime-dec24-wave2/verify.py --rebuild --self-test
    python3 -m unittest tests.test_node_runtime_i3927_dec24_wave2_115
