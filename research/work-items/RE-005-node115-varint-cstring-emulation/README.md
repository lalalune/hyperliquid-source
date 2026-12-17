# RE-005 · u64 varint writer and owned CString converter against #115 instructions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Refs [#3929](https://github.com/lalalune/hyperliquid-source/issues/3929). Base `e58a77620`.
Addresses are ELF virtual addresses with half-open ranges.

**Question:** do the Rust writer and converter agree with the target's own
instructions, including vector capacity and refused allocations?

Their original packets ([writer](../RE-005-varint-buffer-writer-115/),
[converter](../RE-012-owned-cstring-115/)) froze expectations from equations written
by the same author; the converter packet says it is not an instruction interpreter.
Two package copies, [octet scalar](../../../src/node115-octet-record-encoder/scalar/)
and [command cstring](../../../src/node115-command-construction/cstring/), had no tests.

## Observations

[verify.py](verify.py) interprets the authenticated bytes with `tools/x86_115.py`.

| Body | Role | Instructions interpreted |
| --- | --- | ---: |
| `0x5822910..0x5822b90` | u64 writer | 168 of 168 |
| `0x5963a10..0x5963a9e` | vector growth | 39 of 41 |
| `0x5963650..0x5963739` | allocate or reallocate | 57 of 74 |
| `0x141e960..0x141eada` | CString converter | 102 of 106 |
| `0x141e170..0x141e251` | terminator and finalizer | 24 of 73 |

- **Writer, 3,045 rows:** 17 values around every width threshold, 15 starting
  capacities, every starting length, and refusal of each allocation request.
  Rows record the bytes, length, capacity and request sizes left in the vector.
- **Converter, 4,231 rows:** 26 input lengths up to 34, all eight pointer
  alignments, a NUL at every position, selected second NULs, and refused allocation.
- The Rust matches every row in debug and release builds, including capacities.
  When the payload request is refused, both keep the marker already written.
- The payload request width cannot be observed: changing the two-byte request from 2
  to 1 at `0x5822a74` alters no row, because `max(8, 2 * capacity)` covers it.

## Negative controls

Eleven one-byte changes to the target are interpreted again. Nine change rows or halt.
The other two, the request width above and the short-scan limit at `0x141e9b6`, are
recorded as equal behavior. Separately, seven wrong Rust sources compile and fail.

## Reproduction

```sh
python3 research/work-items/RE-005-node115-varint-cstring-emulation/verify.py
python3 -m unittest -v tests/test_node115_varint_cstring_emulation.py
```

Python 3.12.3 and Cargo 1.95.0; [offline.log](offline.log) has the output.

## Limits

Allocator, `memcpy` and fatal-allocation calls are hooks, so their bodies are not
tested. [verification.json](verification.json) lists every instruction not reached:
size overflow, over-aligned allocation, and finalizer paths for other capacities.
The fatal call is compared with the Rust error value; unwinding is not. Register
layout and machine code are not compared. No captured binary was executed, no library
source changed, and no gate or byte count changes. Next: the callers' handling of a
partly written vector after a refused payload request.
