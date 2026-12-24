# RE-007 #3916 risk — multi-entry series resolution in spot dispatch

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 22ab735b520da926c0c975091183863ec088e6a2. Change types: non-ui.

## Reproduce

From repository root, with fresh direct children of work. Only independently
compiled probes run natively. Target instructions are interpreted offline.

```bash
set -eo pipefail
q=research/work-items/RE-007-node115-nested-key-iterator-source/spot-series-probes
for i in 6 7; do bash "$q/replay.sh" work/spr$i | diff - "$q/results.txt"; done
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
make verify catalogue-check
```

## Evidence

Proof of change: ../spot-dispatch tested length zero and one. This replay
retains the same filtered and queued workload and adds unrelated rows to
both maps in the optimized Rust probe and the interpreter. Each has 28
entries. Rust dispatch uses Series::lookup in src/node115-oracle-nested-keys/src/spot.rs.
The physical fixture uses 32 buckets, duplicated leading controls and
reverse u64 indices. The requested row, when present, is last in dense
order. Synthetic storage exercises lookup only, without testing insertion.

Runtime logs: results.txt includes tool versions, full new FDE bytes,
SHA-256s, two samples, instruction counts and LF-joined transcript digest.
ELF VAs use exclusive ends. Both builders reach 0x3c087b0 via 0x64e5a60.
At 0x3c087f4 and 0x3c08871 the same 0x47172c0 helper calls 0x45927a0.
The probes at 0x3c08802 and 0x3c0887f resolve to 0x3ed2180 and 0x3ed2280.
They use the high seven bits for tag comparison and mask the bucket
position. Each group checks key candidates before an empty byte can end
the search. The first compares +8 of stride 24, the second +152 of stride
160. At 0x3c0881c the first result supplies the second lookup key.
Both calls and the full probe bodies use the interpreter without lookup hooks.

## Implementation and comparison

Test results: 64 matching dispatch traces covering both visitors, both
pair indices, filtered hit or skip, fallback, either side, equal sides and
maximum series. There were 502 group visits for 416 token queries and
387 for 312 series queries. The replay checks complete projected events,
allocation sizes, remaining rows and heap against Rust. Changing either
key displacement by eight loses #251. Nine crate tests passed. Two builds
agree after remapping the fixture path. Without remapping, executable
hashes differed while transcripts agreed. Base make doctor and make verify
passed. Base catalogue-check reported stale research/catalogue/byte-coverage.json.

No byte masks or registration. This checks caller behavior, with no
compiled identity, native map layout, allocator, formatter, unwind or
full gate claim. Earlier hooks are unchanged. Next isolate the two
bounds stops for inconsistent dense indices before event append.
