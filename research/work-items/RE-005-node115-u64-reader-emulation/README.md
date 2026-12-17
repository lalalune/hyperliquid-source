# RE-005 · one-word and four-word u64 readers against #115 instructions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: serialization. Refs [#3929](https://github.com/lalalune/hyperliquid-source/issues/3929).
Base `38847cf3b`. Addresses are ELF virtual addresses with half-open ranges.

**Question:** does the Rust reader agree with the target's own instructions on values,
errors, cursor position and the stored byte charge?

The [original packet](../RE-005-node115-u64-reader-state/) froze expectations from
equations written by hand and says they are "not a target interpreter". The package
tested here, [gossip request reader](../../../src/node115-gossip-rpc-request/reader/),
had no tests.

## Observations

[verify.py](verify.py) interprets the authenticated bytes with `tools/x86_115.py`.
The target holds two compiled copies of each reader; both share the short-input helper.

| Body | Role | Instructions interpreted |
| --- | --- | ---: |
| `0x2cd7ac0..0x2cd7ba5` | one word, first copy | 69 of 69 |
| `0x2cd7d90..0x2cd7fac` | four words, first copy | 140 of 144 |
| `0x5821250..0x5821335` | one word, second copy | 69 of 69 |
| `0x5821540..0x582171f` | four words, second copy | 126 of 130 |
| `0x58225c0..0x58226fc` | input of eight bytes or fewer | 85 of 95 |
| `0x5822700..0x582270e` | invalid-marker error | 5 of 5 |

- **2,571 rows, equal in both copies.** One word: all 256 markers at lengths 1, 8, 9
  and 10. Four words: all 256 combinations of the four encodings, truncation at every
  byte of four messages, and invalid markers at every position. Both: charge limits
  around every overflow and refusal boundary.
- The Rust matches every row in debug and release builds.
- Each input ends at the last mapped byte, so a read past the input would halt the
  interpreter. None does.
- After a refused limit the increased charge stays stored. After a four-word read fails
  part way, all 32 bytes stay charged.

## Negative controls

Twenty-one one-byte changes to the target each change rows or halt. One clears the wrong
register at `0x58212f8`: the short-input helper then decodes payloads as big-endian, so
the caller's zero in EDX is what selects little-endian. Separately, eight wrong Rust
sources compile and fail.

## Reproduction

```sh
python3 research/work-items/RE-005-node115-u64-reader-emulation/verify.py
python3 -m unittest -v tests/test_node115_u64_reader_emulation.py
```

Python 3.12.3 and Cargo 1.95.0; [offline.log](offline.log) has the output.

## Limits

[verification.json](verification.json) lists every instruction not reached: two panic
tails in each four-word body, and the helper's nine-byte branch, which these callers
cannot reach because they pass it at most eight bytes. Limit modes other than 0 and 1,
overlapping buffers, register layout and machine code are not compared. No captured
binary was executed, no library source changed, and no gate or byte count changes.
Next: replay the request decoder `0x5aac6a0` and its u32 tag reader `0x5821150`, whose
expectations are also hand-written equations.
