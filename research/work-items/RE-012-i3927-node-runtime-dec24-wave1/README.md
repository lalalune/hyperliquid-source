# RE-012 #3927, dec24 wave 1: three async drop shapes (6 FDEs, 1,382 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component `node-runtime`, inventory set C (no panic Location; all callers are node-runtime functions). No gate changes. The captured binary is parsed, never run.
- Result: every byte outside the relocation fields is equal over the complete `.eh_frame` FDE at each address.

| Key | #115 starts | Bytes | Dependency tag | Compiled function |
| --- | --- | ---: | --- | --- |
| `join` | `0x2ac0140`, `0x2ca3cd0` | 181 | rust-core | drop glue of an async fn future awaiting a blocking file operation |
| `sweep` | `0x2ac24f0`, `0x2ca6090` | 245 | rust-core | drop glue of an async fn future that awaits `join` once per entry of a consumed BTreeMap |
| `two_phase` | `0x2ca8130`, `0x5a59110` | 265 | rust-core | drop glue of an async fn future with two suspend points |

None of this is first-party credit: drop glue is tagged `rust-core` as in RE-001.

## Observed

- `join`: state byte +0xa0. State 0 frees the String at +0. State 3 walks two nested states (+0x98, +0x90). The
  innermost frees a String at +0x48 (not started) or drops a tokio JoinHandle at +0x88 (`0xcc -> 0x84`
  compare-exchange, else vtable slot +0x20). Then the String at +0x20 is freed.
- `sweep`: one suspend point (state +0x8be). In order: `join` future +0x800 (calls the `join` window of the same
  copy), BTreeMap IntoIter +0x7b8 (`dying_next` until empty), BTreeMap +0x7a0, drop flag +0x8bc, then the values
  at +0 (`0x2aa6610` / `0x2c90dc0`) and +0x720 (`0x2ab8410` / `0x2c9c770`).
- `two_phase`: state +0x1d, callers are the gossip connect paths. State 3 holds a value at +0x38 passed to a nested
  future (+0x520, awaitee +0xa20). State 4 holds two parameters (+0xc0 dropped first, then +0x28) or an awaitee
  at +0x208.

## Inferred, not established

- All type, field and function names are ours. Leaves are opaque stand-ins of the right size, so the matches show
  offsets, drop order, flags and niches, not the real field types.
- That `join` wraps a `tokio::fs` call is inferred from the JoinHandle and the two owned Strings.
- `sweep` needs a one-byte parameter between the drop flag and the state byte. An eight-variant enum reproduces
  it; the real type is unknown.

## Checks

`verify.py` checks the target digest, that each window is one complete FDE, equality outside relocation fields, that
each direct call lands on an FDE start or in the PLT, that referents and destinations correspond one to one, and the
address of `_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty
`CARGO_HOME`, and requires the committed bodies. It also compares unwind records: 4 are equal, and the two
`two_phase` records differ only in object-end padding. `--self-test` rejects one flipped bit at every byte outside the
relocation fields plus six structural corruptions per window. Output: [offline.log](offline.log).

`bodies.bin` keeps relocation fields zero. Their destinations in `records.json` are decoded from #115 operands, so
they are observations, not output of the build. The harness has no dependencies.

    python3 research/work-items/RE-012-i3927-node-runtime-dec24-wave1/verify.py --rebuild --self-test
    python3 -m unittest tests.test_node_runtime_i3927_dec24_wave1_115
