# RE-004 #3908 — spot admission through both metadata probes

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Static observations
and independent Rust semantics. No execution of captured code.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, Rust 1.95.0 and the
parent packet's pinned ELF readers, run

```sh
p=research/work-items/RE-004-node115-order-band-source
d=$p/spot-row-probes
bash "$d/check.sh"
sha256sum -c "$p/MANIFEST.sha256"
sha256sum -c "$d/MANIFEST.sha256"
```

The script compares fresh static output against static.log, then replays the
parent verifier and runs formatting, Clippy and locked offline debug/release
tests using the existing Cargo.lock. See check.log for the original results.
Only synthetic data enter the Rust tests. No linker or target runtime needed
for static replay. No change to the shared catalogue.

## Evidence

The earlier RE-004-order-band-gates-115 packet stubbed both finders. The parent
Rust model consumed flattened keys. The new packed module follows the actual
row and bucket accesses of those two direct calls. ELF VAs below are half-open.
Parent records.json contains the complete gate bytes. The replay rechecks the
gate FDE [0x3c0f840,0x3c0fb01), slot 0x64e6a90, its four direct calls and both
244-byte finder FDEs. All 488 finder bytes are decoded in static.log.

| Gate call | Core relative to state | Finder FDE | Entry key | Result use |
|---|---|---|---|---|
| 0x3c0f93e | +0x58 | [0x3ed2180,0x3ed2274) | 24*i+8 | load 24*i+16 at 0x3c0f96a |
| 0x3c0fa8b | +0xe8 | [0x3ed2280,0x3ed2374) | 160*i+152 | membership only |

Both finders read rows, count, controls and mask at core offsets 8,16,24,32.
The 0x39 shift selects the high seven hash bits. Starting at hash & mask,
the code compares 16 controls and consumes matching lanes lowest first.
For each lane it masks the sum and loads a little-endian index at controls
minus eight times (bucket + 1). An unsigned index >= count branches to
the bounds call before the row read. The second helper's multiply by five
then shift by five establishes the 160-byte stride missing from the singleton
path. Only after exhausting candidates does an 0xff lane end the search.
Otherwise increments are 16,32,48,... with masking after each addition.

Both sets of eight RIP references resolve to four location records and two
shared relocated destinations. The static log includes record tails and path
suffixes. The index error points to indexmap/src/map/core.rs:59:35, distinct
from the caller's later bounds check. The other three locations name
hashbrown-0.15.2. Function identities beyond those references remain open.

## Results and limitations

The new src/node115-spot-price-band/packed.rs accepts fixed-width arrays and
precomputed hashes. tests/packed.rs exercises both row layouts, high-bit keys,
wrap and tag collisions, a third-group hit, empty-lane timing, malformed
indices, singleton bypass, exclusion precedence, misses and the inclusive
99,999,000 cutoff. Six integration tests passed in each profile. Static replay
rejects both in-memory key displacement mutations. No normalization, compiled
identity, new window registration or gate requested. Existing vendored finder
comparisons remain separate.

Assume valid unique keys, native mirrored control tails and power-of-two
bucket counts. InvalidTable bounds scanning on incomplete or impossible
snapshots. EntryIndex and TokenIndex represent native panic paths without
unwinding. The caller supplies non-null slices, logical exclusions and hashes
from outside this model. No pointer recovery or validation of hash consistency.
Next resolve the exclusion tree at 0x3c0f86c before either probe.
