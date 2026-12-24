# RE-012 #3927, dec24 wave 5: a third payload of the profiled lock record, and a record that owns a channel sender (2 FDEs, 616 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component `node-runtime`, inventory set C. No gate changes. The captured binary is parsed, never run.
- Result: every byte outside the relocation fields is equal over the complete `.eh_frame` FDE at each address.

| Key | #115 start | Bytes | Compiled function |
| --- | --- | ---: | --- |
| `rows` | `0x4e50550` | 338 | drop glue of the wave 3 lock record, payload with a map of plain entries |
| `sender` | `0x4df68c0` | 278 | drop glue of a record that owns a tokio mpsc sender, an Arc and two values |

This is drop glue, tagged `rust-core` as in RE-001. It is not first-party credit.

## Observed

- `rows`: same record as wave 3 (mutex, name, inner lock, two large values, optional stamp). The payload is a map that is
  either a ring buffer of 40-byte entries or a B-tree. Its entries own nothing, so only the buffer or tree is freed.
- `sender`: the sender's Arc is at +0x50. Its block has the sender count at +0x1c8, the send list at +0x80, and a waker at
  +0x100 with its state word at +0x110. When the count reaches zero, `0x581b8c0` is called (registered as tokio 1.44.2
  `mpsc::list::Tx::close`) and the waker is taken and woken.
- `sender` then releases an Arc at +0x58, the value at +0x78 (`0x4de74b0`) and the value at +0 (`0x4dfe2f0`, registered
  as the drop glue of a struct with a Vec, a u64 and an enum of two sets). It has four separate abort blocks for a
  panic during cleanup. A flat struct gives two; two levels of nesting around the sender give four.

## Inferred, not established

- All names are ours. Leaves are opaque stand-ins of the right size, so the match shows offsets, drop order and niches,
  not the real field types. The message type of the channel is unknown.
- The nesting (sender and Arc, then those with the value at +0x78, then the whole) is one arrangement that reproduces
  the abort blocks. Others may too.
- 24 bytes at +0x60 have no drop code. Their contents are unknown.

## Checks

`verify.py` checks the target digest, that each window is one complete FDE, equality outside relocation fields, that
each direct call lands on an FDE start or in the PLT, that referents and destinations correspond one to one, and the
address of `_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty
`CARGO_HOME`, and requires the committed bodies. It also compares the unwind records; the verdicts are in
[offline.log](offline.log). `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six
structural corruptions per window.

`bodies.bin` keeps relocation fields zero. Their destinations in `records.json` are decoded from #115 operands, so
they are observations, not output of the build. The harness has no dependency outside this packet. Its tokio channel
block is a layout stand-in written for this packet, not tokio source.

    python3 research/work-items/RE-012-i3927-node-runtime-dec24-wave5/verify.py --rebuild --self-test
    python3 -m unittest tests.test_node_runtime_i3927_dec24_wave5_115
