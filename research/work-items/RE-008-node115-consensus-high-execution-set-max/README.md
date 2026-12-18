# RE-008 · Execution-state maximum over 32-byte rows

Issue #3926. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and offline compilation only.

## Evidence

Change types: non-ui

Proof of change: The [ABCI result digest path](../RE-017-abci-result-digest-115/README.md)
identifies two comparator calls inside the execution-state routine at
0x4dfe6d0. This packet resolves the first comparison, called at 0x4dff3c6.
The caller tests AL and selects the later row on less or equal, advances
32 bytes and stores the selected leading word at +0x2d0. The comparison
orders an unsigned 64-bit word first. Only ties require lexicographic
comparison of the ordered set of 20-byte keys. The inferred Rust row
`(u64, BTreeSet<[u8; 20]>)` and a comparator taking a context and two
references to row references reproduce the full 230-byte FDE. Original
type names and the meaning of the word remain unknown.

| Body | Rebuild | Node #115 | Raw equal | Equal outside fields |
| --- | --- | --- | ---: | ---: |
| compare_rows | 0x2ba70 | 0x53d7b00..0x53d7be6 | 226/230 | 226/226 |
| Iter::cmp_by witness | 0x2cfa0 | 0x51c88a0..0x51c8e33 | 1391/1427 | 1391/1391 |

Only the first row is newly registered, conservatively attributed to Rust
core ordering. Both rebuilt STT_FUNC extents have exact FDEs. At +218,
the rebuilt PLT32 relocation with addend -4 names the map iterator over
[u8; 20] and SetValZST. Both E8 calls land at the respective iterator entry.
The full iterator body is independently rebuilt in the same ELF. The
existing foundation entry for the iterator is excluded from new credit.
The verifier never consumes a placed body.

| Iterator displacement offsets | Kind | Rebuild | Node #115 |
| --- | --- | --- | --- |
| 118 | GOTPCREL memcmp@GLIBC_2.2.5 | 0xbbb48 | 0x64dfb50 |
| 1366, 1381, 1409 | PC32 navigate.rs line 534 column 47 | 0xb5228 | 0x64a3718 |
| 1396 | PC32 navigate.rs line 161 column 36 | 0xb5258 | 0x64a2068 |
| 1372, 1387, 1402, 1415 | GOTPCREL option::unwrap_failed | 0xbba48 → 0x286b0 | 0x64df830 → 0x1680c10 |

All fields are four bytes. The verifier checks the rebuild's .rela.text
records and decodes each instruction and destination in both ELFs. The
stripped target retains the GLOB_DAT and RELATIVE writers. The checks
include the full rustc source path and both line and column pairs, plus
the [sysroot symbol identification](../RE-002-node115-sysroot-call-link/linked-comparison.json).
The raw excerpts and difference offsets are in bodies.bin, iterator.bin
and records.json. There is no operand placement.

Test results: Both independent empty-home builds agreed. All 460 comparator
and 2,854 iterator one-bit corruptions were rejected across both images.
Tests also reject a changed caller, tie condition, relocation kind,
destination or panic location. Three Rust tests exercise unsigned extrema,
prefix and final-byte comparisons, and equal sets in different tree shapes.

Runtime logs: [Offline verification](offline.log). Reproduce on Linux x86-64
with Rust 1.95.0, GNU binutils 2.42, Python 3.12 and a C build toolchain.

```sh
P=research/work-items/RE-008-node115-consensus-high-execution-set-max
python3 -B "$P/verify.py"
python3 -B -m unittest -v tests/test_consensus_high_execution_set_max_115.py
export CARGO_TARGET_DIR="$PWD/work/execution-max-test"
(cd "$P/harness" && CARGO_HOME="$(mktemp -d)" cargo test --offline --locked)
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The harness uses the vendored lock, tikv-jemallocator 0.6.0, edition 2021,
O3, overflow checks, ThinLTO, v0 symbols and two codegen units. It adapts
the MIT [RE-002 collection instantiations](../RE-002-node115-sysroot-residual-census/harnesses/rsc_b_h5/lib/src/lib.rs)
to keep the iterator out of line. A smaller comparator-only build yielded
a 1,379-byte iterator with different loop layout. The extra instantiations
are a compilation condition. They do not establish use of those maps by
the caller. No release binary is run.

The second, 64-byte path at 0x4dff456, the enclosing execution-state
routine, transitive runtime implementations, unwind equivalence and
component identity remain open.
