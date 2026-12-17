# RE-001 · Four Rust leaves against #115 instructions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Refs [#3929](https://github.com/lalalune/hyperliquid-source/issues/3929).
Addresses are ELF virtual addresses with half-open ranges.

**Question:** do these four crates agree with results computed from the target's own
instructions? Their existing tests use relations or reference values written by hand.

## Observations

[verify.py](verify.py) interprets the authenticated bytes with `tools/x86_115.py`.
The Rust matches every row in debug and release builds.

| Crate | Complete body | Interpreted instructions | Rows |
| --- | --- | ---: | ---: |
| [two-span-projection](../../../src/node115-two-span-projection/) | `0x152e360..0x152e3d2` | 37 of 37 | 912 |
| [buffer-hash32](../../../src/node115-buffer-hash32/) | `0x61da8b0..0x61daa52` | 110 of 110 | 988 |
| [newline-requests](../../../src/node115-newline-requests/) | `0x1686bd0..0x1686e46` | 159 of 173 | 3,717 |
| [ready-identity](../../../src/node115-ready-identity/) | `0x154cd10..0x154ce3b` | 79 of 80 | 322 |

- **Spans:** word extremes and wrapping products, plus 400 mixed inputs. When the
  count equals the remaining space, either branch gives the same empty second span.
- **Hash:** lengths 0 to 80, three alignments, four seeds, and null input with any length.
- **Newlines:** every `a`/LF string up to five bytes, with callbacks that fail or edit
  the flag at each request. Longer inputs place LF at every position and alignment.
  Any nonzero flag indents, and callback status 7 is returned as 1.
- **Ready scan:** every list of up to three near-matching records, and counters around
  `2^63 - 1`. The target restores the borrow counter on every return. A first use
  registers the thread-local once and still finds the key; a destroyed one panics.
  The Rust does not model those two thread-local states.

## Negative controls

Twelve one-byte changes to the target are interpreted again. Eleven change rows or
halt; the span split on equality is the recorded equal case. Separately, twelve wrong
Rust sources compile and fail, three per crate.

## Reproduction

```sh
python3 research/work-items/RE-001-node115-even-leaf-emulation/verify.py
python3 -m unittest -v tests/test_node115_even_leaf_emulation.py
```

Python 3.12.3 and Cargo 1.95.0; [offline.log](offline.log) has the output.

## Limits

`bcmp`, the writer callback, thread-local registration and both panic calls are hooks.
The shared interpreter has no `fs:` support, so `verify.py` decodes those eight
accesses without the prefix and adds a chosen thread pointer.
[verification.json](verification.json) lists the 15 instructions not reached, which
include padding and the newline scan's re-check after a false match. Machine code,
original types and callers are not compared. No captured binary was executed, no
library source changed, and no gate or byte count changes. Next: model the
thread-local states of `0x154cd10` together with its two callers.
