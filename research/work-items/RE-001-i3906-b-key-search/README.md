# RE-001 · Upper deque key searches · Issues #3906 and #11390

Component: `foundation`; dependency: Rust alloc. Sole target: Linux x86-64
Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline: `a3789dace4` plus this packet and the integrated ring tests.
New code is MIT; Rust alloc retains its MIT OR Apache-2.0 terms.

Four independently compiled `VecDeque::binary_search_by` symbols match four
complete upper `.text` FDEs, **1,869 raw-equal bytes**. No normalization,
operand replacement, external call, data reference or LSDA is involved.
These are dependency windows. Foundation identity remains false and its
whole-component denominator remains open.

| Target virtual address | Bytes | Key and row layout | Checked incoming call |
| --- | ---: | --- | --- |
| `0x57f3ce0` | 357 | signed i64, 136-byte row | `0x4dc4438` |
| `0x57fba40` | 378 | four-byte array, 16-byte row | `0x5a63a48` |
| `0x57f6b50` | 373 | four-byte array, 40-byte row | `0x4d56830` |
| `0x57fa110` | 761 | tagged key, 24-byte row | `0x4dd9d4f` |

## Evidence and limits

The signed search uses signed comparisons at row offset zero. The array
searches byte-swap the first four bytes before unsigned comparison, preserving
lexicographic byte ordering rather than little-endian integer ordering. The
tagged search compares the outer tag, then the scalar selector or the pair's
word and selector, as in the integrated `tagged_key.rs`. All searches split
the deque and return logical indices across both spans.

`verify.py` reads actual target FDE extents and complete compiler symbol
sizes. It checks every byte, rejects external references, and pins one
disassembled incoming call per function. These callers receive no credit.
The nominal application key and payload types remain unresolved; the payload
arrays instantiate the observed row sizes. No application behavior, whole
caller reconstruction, or whole-ELF equivalence is claimed.

The probe imports the existing independent `ring_search.rs` and `tagged_key.rs`
implementations directly. The new Rust test checks signed boundaries and byte
ordering at every ring split, including unsuccessful searches before and after
the stored range. Python controls reject a corrupted compiled byte, changed
FDE extent, added LSDA, trailing compiled bytes, redirected incoming call and
external call/load/jump instructions. Records pin the integrated source and
probe files; the registry pins both records and the compiler-output hex.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0
(`59807616e 2026-04-14`) and GNU binutils. The Cargo probe uses edition 2021,
opt-level 3, ThinLTO, overflow checks and tikv-jemallocator 0.6.0. All Cargo
dependencies use committed path patches; the lock contains no registry URL.
Neither the captured ELF nor the probe executable is run. Only reconstructed
Rust unit tests are executed.

```sh
python3 -B research/work-items/RE-001-i3906-b-key-search/verify.py --rebuild
python3 -B -m unittest tests.test_foundation_b_key_search_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
python3 tools/byte_window_overlaps.py
```

`--target-dir /absolute/path` selects an isolated rebuild directory. The
offline log records two independent clean builds and the checks above.
The next open question is the remaining partition-point family: direct
standard-library probes currently differ in extent and control flow and
receive no credit here.
