# RE-010 #3924 · Physical referrer entry position

Component action-dispatch, Linux x86-64 #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 97f2d3c2e8434a4bb08020f3f75ba14512ed4723. Independent MIT Rust
in src/node115-referral-code/index.rs replaces the need for a decoded
address map when asking for entry presence and insertion index.

## Observations and inference

offline.log includes readelf FDE bounds, the full search at ELF VA
[0x4556550,0x4556717) and selected caller bytes (.text offset VA - 4096).
All five indirect comparisons resolve via the memcmp relocation at
0x64dfb50. RDI supplies capacity, storage, head and length at 8-byte
intervals. For valid sorted unique rows, the 20-byte key starts at
104*i. On wrap the physical zero key partitions searches. Equal returns
the first segment length immediately. Otherwise each half-search keeps
the midpoint for less or equal and adds one for a final lesser key.
0x4556702 adds the first segment length when returning from the second.
RAX 0/1 indicates occupied/vacant and RDX is the logical position.
0x3ccb8c8 feeds the entry builder, whose occupied arm writes one at
0x3ccb9d3. Registration checks that byte after passing state+0xf8 and
rejects with 0xa8. A miss above 63 rows can change representation.

## Reproduce from repository root

Python 3.12, Capstone 5.0.7, GNU readelf and rustc versions in offline.log.
Sibling volume-deque replay supplies digest and parent checks and builds
the independent probe with rustc --edition=2021 -O. Existing Cargo.lock.

```sh
d=research/work-items/RE-010-node115-referral-code-source
for k in address-index volume-tree volume-deque; do python3 "$d/$k/replay.py" | diff - "$d/$k/offline.log"; done
cargo test --locked --offline --manifest-path src/node115-referral-code/Cargo.toml
sha256sum -c "$d/address-index/MANIFEST.sha256"
```

## Results and limitations

49,168/49,168 positions agree across eight capacities and every head,
including empty, full, hits and gaps. Python uses decoded key and row
sizes with two slices, Rust uses logical binary search. All 24 changed
instructions rejected. Nine tests passed (tests.log removes checkout
prefix), both volume logs reproduced. Snapshot layout errors are local.
No tree conversion, native mutation, captured execution, compiler byte
comparison, masks, window registration or gate claimed. Next connect
the code index and test competing rejections.
