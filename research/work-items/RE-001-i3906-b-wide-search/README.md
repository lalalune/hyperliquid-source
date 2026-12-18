# RE-001 · Foundation wide-key ring searches · Issue #3906

Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

One independently compiled Rust alloc `VecDeque::binary_search_by`
symbol equals two complete 582-byte FDEs. The two bodies contain only
local branches and argument or stack accesses. Neither body has a call,
external literal, GOT reference, LSDA or relocation. The 1,164 bytes
are dependency coverage. Foundation identity remains open.

| Search start | Incoming call | Static evidence in the caller |
| --- | --- | --- |
| `0x4559810` | `0x43c8bae` | Zero-extends the low word into a four-word key, tests for a hit and copies 32 bytes at row offset 32 after wrapping the logical index. |
| `0x57fbbc0` | `0x4dc9ceb` | Tests the result and branches on a miss with at least 64 existing rows to take the deque before conversion. |

The probe compares the first four little-endian 64-bit limbs of each
64-byte row. Subtracting low to high yields the final unsigned borrow.
The bitwise OR of the differences distinguishes equality before the
borrow determines order. Neither the payload type nor the original key
type is established. The two callers receive no credit.

The rebuild uses the integrated comparator, a function pointer to retain
the generic search and the locked jemalloc dependency. The verifier
compares compiler output from the symbol table to both target extents
without operand changes. It also checks each direct caller independently.
Tests change a compiled byte, extend either FDE and redirect each call
to the other identical body. The Rust test checks borrow across limbs and
insertion into a wrapped logical sequence. Rust alloc retains its MIT OR
Apache-2.0 terms.

## Offline reproduction

Use GNU binutils, rustc 1.95.0 and the locked crate cache. Commands run
from the repository root. Neither ELF is executed.

```sh
python3 -B research/work-items/RE-001-i3906-b-wide-search/verify.py --rebuild
python3 -B -m unittest tests.test_foundation_b_wide_search_115 -v
cargo test --manifest-path src/node115-base/Cargo.toml --offline --locked
python3 tools/byte_window_overlaps.py
```
