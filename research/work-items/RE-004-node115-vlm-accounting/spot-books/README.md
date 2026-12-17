# RE-004 #3913 fees | Book pricing through the balance fold

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3a03f65782418022329b1e896f4d48f43fba25d5. Independent MIT implementation
in src/node115-fees/src/spot_books.rs, exported by lib.rs. Reuses independent
static fixtures from RE-011-i3918-precompile-routing/spot-{paired-price,book-median}.

## Evidence

Change types: non-ui

Proof of change: spot-index required a supplied final price per leg. The new
reader computes it from signed first levels and stored words. In
tests/spot_books.rs an intermediate price of 10 with scale 10 passes through
the original leg. Its ordinary price 200 becomes 125 with a complementary
book. For balances 299 and 199, VolumeMap::spot_base changes from 400 to 250.

ELF VA 0x3bf6406 and 0x3bf6471 in the prior route replay use slot 0x64e4e90.
Its RELA selects 0x3c11570. Pair +0 supplies the token. At 0x3c1184d the
third argument supplies the vector of 288-byte books. 0x38d2790 uses
nonzero unsigned magnitudes from both sides and always includes +264.
The paired path checks two results at 0x3c1175a and 0x3c1178b. The first
stored word must be nonzero. Peer levels reverse and complement from
100000000 with equality rejected. Stored zero still converts. The higher
bid and lower nonzero ask each vote twice when present, stored words once.
The unsigned floor median at 0x452aec0 falls back to local pricing on zero.

Runtime logs: offline.log records raw FDE disassembly, RELA rows, hashes,
tools, sampled actual and expected pairs and full stream digests. tests.log
records focused tests. Run at repository root with assertions enabled

```sh
q=research/work-items/RE-004-node115-vlm-accounting/spot-books
python3 "$q/replay.py" >/tmp/books.log && cmp /tmp/books.log "$q/offline.log"
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Test results: 56 Rust and five Python passes. Prior indexed replay reproduced.
Debug and release each matched 20000 paired and 32768 ordinary cases including
signed minimum, unsigned maximum and strict complement boundaries. Each price
also went through direct routing and conversion of 199 at zero decimals.
Output -2 denotes missing, -1 refused. Swapping member order changes 321 of
10000 comparisons. Initial probe used the wrong fixture parent, corrected
before collecting results.

Static projections only. Complete consistent reverse mappings, exclusions,
member pairs and first keys supplied logically. No invalid backing, panic
ordering, allocator effects, native execution, compiled matches, masks,
registration or gate claim. Next recover the exclusion tree at +0x210
and connect the member maps to the pair reader.
