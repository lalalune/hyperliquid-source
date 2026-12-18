# RE-001 · Foundation deque searches · Issue #3906

Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Four complete upper `.text` FDEs match two independently compiled
`alloc::collections::vec_deque::VecDeque::binary_search_by` symbols. This
adds 2,042 bytes of Rust alloc dependency coverage. The first-party
foundation count and its identity gate remain unchanged.

| Starts | Size per FDE | Probe key | Payload |
| --- | ---: | --- | --- |
| `0x4552940` | 596 | `(i32, u32, u32)` | `[u32; 7]` |
| `0x45580d0`, `0x45582c0`, `0x455a070` | 482 | `(u64, bool)` | `[u64; 3]` |

## Evidence

The functions split the ring using capacity, head and length. When a
second span exists they first compare its leading key, then binary search
the selected span. The second span's result includes the first span's
length. Both layouts step by 40 bytes. The first uses signed comparison
at offset 0 and unsigned tiebreakers at 4 and 8. The second compares an
unsigned word at 0 followed by a byte at 8. The original nominal types,
payloads and application callers are unresolved. A two-variant field
can give the same comparison as the boolean in this probe.

The probe imports the integrated ring comparator by path. It takes
function pointers to retain complete symbols. The compiler emits 1,078
distinct bytes. The three 482-byte copies are identical without masking.
All four bodies contain only local branches and register-based memory
accesses. There are no calls, GOT references, literal pool references,
LSDA pointers or normalized fields. The verifier reads symbol sizes
from the built ELF, checks the captured FDEs directly and disassembles
the compiler output at zero. No target operand enters the build.
The hex stream comes only from Cargo output. Neither ELF is run.
The sysroot code retains the Rust MIT OR Apache-2.0 terms.

An earlier candidate at `0x4da39a0` belongs to the order-book registry.
The partition search at `0x4550fd0` belongs to bridge and also changed
extent in a reduced probe. Both are excluded.

## Offline replay

From the repository root with GNU binutils, rustc 1.95.0 and the locked
Cargo dependencies cached, run

```sh
python3 research/work-items/RE-001-i3906-b-ring-search/verify.py --rebuild
python3 -m unittest tests.test_foundation_b_ring_search_115 -v
cargo test --manifest-path src/node115-base/Cargo.toml --offline --locked
python3 tools/byte_window_overlaps.py
```

Omit `--rebuild` for the frozen comparison. The Python controls reject
a changed symbol byte, shortened FDE, call, RIP-relative load and
external or indirect jump. Rust tests check empty rings, hits and gaps
across the wrap with signed, unsigned and flag boundary values.
