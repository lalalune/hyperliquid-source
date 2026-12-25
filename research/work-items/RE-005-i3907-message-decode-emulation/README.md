# RE-005 #3907: the seven-way consensus message decoder of #115 run whole

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no new byte windows.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses with
  half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `d40ce4420b`.
- Claim status: the rows are observations, produced by interpreting target instructions with
  `tools/x86_115.py` on wire bytes. "Msg" is the type name in the target's own error; other names are descriptive only.
- Scope: the issue's behaviour criteria (every variant, scalar boundaries, malformed prefixes, budget and allocation
  failure) for `0x2b6aea0..0x2b6bae9`, the largest decoder that had not run
  (`RE-005-i3907-codec-execution-census`), and the codec functions below it.

An address and a compact u32 come first. The jump table is at `0x604ba4`.

| Variant | Content | Decoder |
| ---: | --- | --- |
| 0 | byte buffer behind a shared pointer | `0x232bd60`, then a 40-byte cell |
| 1 | timeout certificate | `0x2e3c6c0` |
| 2 | signature, block header | `0x2cd7830`, `0x2cdc130` |
| 3 | signature, address, five u64, 32 bytes | `0x2cd7830`, `0x2e41660` |
| 4 | signature, address, three u64, quorum certificate | `0x2cd7830`, `0x2e41ae0` |
| 5 | signature, address, u64, u32, i64, u64, optional heartbeat snapshot | `0x2706b60` |
| 6 | signature, two addresses, u32, u64 | `0x2706fa0` |

## Rows

`vectors.tsv` has 5,993 inputs. Each fixes the result or error, the bytes used, the stored budget, the bytes that the
target's encoder `0x5823750` gives for the decoded value, and every allocator call in order. One sample per variant is
cut at each byte, has each byte replaced by `fe`, runs under each limit, and runs with each allocation refused.

Findings:

- An unknown variant is `UnexpectedVariant` of "Msg" with range 0 to 6.
- Each number is claimed on its own. A short budget therefore fails at the first number that does not fit, not before
  the first read.
- Votes, weights and addresses go into ordered maps and sets, where the last row of a key wins.
- A returned error leaves nothing allocated.

## Rust comparison

`ForwardFrame::decode` in `src/bincode-fork/src/forward.rs` was written as the inverse of the writer, with a local
policy for the variant number and the budget. It now follows the target: a compact u32, the target's error for an
unknown variant and for the options of the snapshot, and one claim per number. The limits in `tests/forward.rs` move
from 37 and 38 to 40 and 41, because the variant number claims four bytes instead of one.

`tests/message_emulation_115.rs` compares the 5,976 rows that return. All agree. Allocator calls are recorded and not
compared, because `ForwardFrame` keeps rows in vectors. `node115-bincode-container-codec` models native ownership for
variants 2 and 4 only. The 17 rows with a refused allocation do not return in the target.

## Controls

- Each of the 99 conditional branches that ran in the 12 functions of `SCOPE` was inverted. 97 change a row. The other
  two, `0x270708e` and `0x270711e`, test a tag again just before a second test that decides.
- `rust_mutants.py`: 9 wrong Rust models fail the test.

## Reproduce

```sh
python3 -B research/work-items/RE-005-i3907-message-decode-emulation/verify.py
python3 -B research/work-items/RE-005-i3907-message-decode-emulation/rust_mutants.py
(cd src/bincode-fork && cargo test --offline --locked --test message_emulation_115)
```

`offline.log` holds the outputs and tool versions.

## Unknowns and limits

- The allocator, memcpy, memcmp, the allocation-error handlers and the panic entries are models.
- 2,218 of the 2,330 instructions of the 12 functions ran. `verification.json` lists the others: unwinding, and paths
  for an error that the counter and the vector never return.
- The caller `0x27005e0`, which adds the clock and the tokio context, ran later, in
  `RE-005-i3907-limited-decode-emulation`.
