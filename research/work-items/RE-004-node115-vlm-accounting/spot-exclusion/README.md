# RE-004 #3913 fees | Exclusion before paired pricing

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f72e6ceb2af886fa4989c3621895a8eee0c5e4ba. Independent MIT Rust
in src/node115-fees/src/spot_exclusion.rs exported from lib.rs.

## Evidence

Change types: non-ui

Proof of change: spot-books required the caller to remove excluded tokens.
The new reader traverses raw nodes and returns ordinary pricing without
consulting membership on equality. For tokens 1 through 38 in mode 3 the
Rust test checks call counts and ordinary 200 versus paired 150.

RELA 0x64e4e90 from 0x3bf6406 and 0x3bf6471 selects ELF VA 0x3c11570
(see replayed spot-books). After indexing the 32-byte pair, the reader
uses its first word as an unsigned key. Root +528 can be null. Node count
is u16 at +98. The initial -1 lane makes the first compare read +8.
At 0x3c115da seta followed by sbb yields 1 for greater, 0 equal and
255 less. Equality jumps to ordinary pricing at 0x3c1184d. Otherwise
height +536 counts edges remaining, with borrow taking the map path at
0x3c11610. Child pointers start at +104 and include the rightmost edge.
Eleven keys fit before count. InvalidNode for oversized, null child or
short backing is a local safeguard. Assumes a finite valid tree.

Runtime logs: offline.log records complete FDE bytes, tools, hashes,
synthetic mode, token, Rust and interpreted map-entry bits. tests.log
records focused tests. Run at repository root with assertions enabled

```sh
q=research/work-items/RE-004-node115-vlm-accounting/spot-exclusion
python3 "$q/replay.py" >/tmp/exclusion.log && cmp /tmp/exclusion.log "$q/offline.log"
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Test results: 58 Rust and five Python passes. Static interpretation stops
at the two branch destinations. Fixtures cover null, full leaf and
two internal splits including the unsigned sign boundary. Initial checks
caught a borrow error, missing synthetic stack and an interleaved test
line. Fixed by capturing the address by value, initializing stack and
serializing test output and stripping the harness dot. No captured execution, compiled comparison,
mask, registration or gate claim. Next resolve the physical member maps.
Both debug and release matched 320 decisions. Inverting equality changed 90.
