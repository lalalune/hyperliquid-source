# RE-001 · #3929 · Restoring the node #115 static corruption controls

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `0b409bfca30796f9e36471db2d2530ca90a5faad`. These replays read the
target as data. No node execution or gate change.

## Blocker and correction

On this baseline, all 108 selected static evidence suites stopped in the ELF
parser with `Expected ELF64 little-endian input`. This happened even for
valid headers because the mutation fixtures passed bytearrays or mappings
to the exact-bytes API. For example, the ABCI context result control at
`tests/test_abci_context_result115.py` never reached its FDE check.
The same error prevented the adjacent-key and finite-ratio collectors from
regenerating their native records from their own read-only mappings.

The tests now supply immutable snapshots at the read boundary. Three fixtures
restore the mutable backing after validating the original image so later
mutations are still visible. The two collectors snapshot their mappings
before parsing. An opt-in packed-word compiler replay also
needed the snapshot after mutating an operand at the actual read site.
The shared parser, original #115 digests, offsets, rejected
inputs and expected exceptions are unchanged.

A second blocker was a packet verification failure at
`tests/test_node115_adjacent_key_last.py`. Nine recorded tool and test
digests in five packets still referred to code from before the latest
input checks. The old pins match the corresponding files at
`41d62ae80725989024468be4a5444021ee454364`. Replay also exposed stale
checker and model fingerprints in three Rust results. Their complete Linux
Rust 1.94.1 rebuilds produced identical native records, generated code
hashes, control results and outputs, down to the original JSON formatting.
Only the input fingerprints changed. Newline handling produced 27,944
evaluations and numeric selection produced 266,848, both with zero differences. The packed-word
replay covered 1,047 initializations and 10,470 step cases, including 6,784
failed compare-and-swap attempts.

## Offline verification

[Selected test files](cases.txt) and [Linux run excerpts](offline.log)
cover both blockers. The initial 108-file replay ran 1,187 tests with one
opt-in compiler test skipped. The explicit compiler run includes that
packed-word test, the other two regenerated Rust packets and the three other affected
evidence suites. The log retains the discovery file name, each unittest
summary, representative failures and the raw compiler replay output.
These focused passes do not measure whole-node coverage.

Run from the repository root with the project analysis dependencies installed.

```sh
p=research/work-items/RE-001-node115-static-control-replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
compiler=$(rustup which --toolchain 1.94.1 rustc)
export HYPERLIQUID_PACKED_WORD_RUSTC="$compiler"
export HYPERLIQUID_NUMERIC_SELECTOR_RUSTC="$compiler"
export HYPERLIQUID_NEWLINE_REQUESTS_RUSTC="$compiler"
python3 -B tools/run_tests.py --only $(cat "$p/cases.txt")
make verify
```
