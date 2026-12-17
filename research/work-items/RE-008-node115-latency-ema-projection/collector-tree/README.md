# RE-001 #3906 Foundation utilities — can both tracker stores feed the row closure?

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base d8701a9e5b95ae75e2a6b16f036d5f7f509c252b. Previously only
the deque lookup was executable. Independent Rust Trackers now dispatches
both searches and projects a selected record through the existing checked
quotient. No captured execution or reference source.

## Evidence

Change types: non-ui

Test results: From the repository root on Linux x86-64 with Rust 1.95.0,
Python 3.12.3, Capstone 5.0.7 and binutils 2.42, run

```sh
d=research/work-items/RE-008-node115-latency-ema-projection
c=src/node115-latency-ema-projection
for q in collector-tree collector-last-row collector-wrapped-lookup; do
  python3 -B "$d/$q/check.py" | diff - "$d/$q/offline.log"
done
cargo test --locked --offline --manifest-path "$c/Cargo.toml"
cargo fmt --manifest-path "$c/Cargo.toml" -- --check
cargo clippy --locked --offline --manifest-path "$c/Cargo.toml" --all-targets -- -D warnings
python3 -B "$d/verify.py" --self-test
python3 -B tests/test_node115_latency_ema_projection.py
```

Proof of change: [offline.log](offline.log) contains both E8 callers,
complete ELF VA 0x5a327a0..0x5a329d8, hashes and both object builds.
The negation overflow path reads the tree root at +8 and height at +16.
On a match the cursor starts at node minus 96 and adds 104 before
loading numerator and denominator at +16/+24. In compiled lookup the
cursor starts at minus 80 and advances 104 to the numerator directly.
The first numerator is therefore at node +24 in both. The 11 values
fit between +8 and +1152. The 11 keys end at +1372 before the count
at +1374. The code descends by a pointer at +1376 + 8 times the index
only when height allows. Both builds agree with the target on seven
geometry operands including the ordinary stride shift. Seven independent
bit flips break that comparison. The parent packet resolves memcmp,
and collector-wrapped-lookup checks the ordinary call destination.

Runtime logs: [tests.log](tests.log) records 16 passing authored Rust tests.
New cases query every intervening gap and hit through 1,025 entries,
all key lanes, unselected assertion cases, signed zeros and infinity.
Six Python tests and parent controls passed. The Rust enum represents
valid stores only. No raw tree parsing, type identity, panic ABI or
construction policy implied. Lookup alone is 364 bytes versus the
568-byte closure including projection. No masks, registration or gate.
Next connect the input key iterator to the collector.
