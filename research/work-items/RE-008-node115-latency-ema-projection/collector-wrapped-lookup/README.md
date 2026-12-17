# RE-001 #3906 Foundation utilities — ordinary collector lookup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 544788b6d279392d5fea877c23da5e4f83eb20a1. The parent RE-008 row closure used a supplied lookup.
This adds the ordinary arm and leaves the tree arm open.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Rust 1.95.0, Python 3.12.3, GNU binutils 2.42
and Capstone 5.0.7. From repository root run

```sh
d=research/work-items/RE-008-node115-latency-ema-projection
s=src/node115-latency-ema-projection
python3 -B "$d/collector-wrapped-lookup/check.py" | diff - "$d/collector-wrapped-lookup/offline.log"
python3 -B "$d/collector-last-row/check.py"
cargo test --locked --offline --manifest-path "$s/Cargo.toml"
cargo fmt --manifest-path "$s/Cargo.toml" -- --check
cargo clippy --locked --offline --manifest-path "$s/Cargo.toml" --all-targets -- -D warnings
python3 -B "$d/verify.py" --self-test
python3 -B tests/test_node115_latency_ema_projection.py
```

Proof of change: The complete ELF VA 0x57f8090..0x57f825b FDE uses a
four-word container (capacity, storage, head, length). For nonempty inputs
0x57f80b1 subtracts capacity once if needed. If length exceeds the first
span, 0x57f80d2 compares the first 20 bytes of physical slot zero against
the search key. Equality returns the split index directly. Less selects
the second span, greater the first. Both loops scale indices by 128,
retain the midpoint on less or equal and reduce the remaining size by
floor(size/2). The final comparison returns the rightmost equal key or
insertion point, adding the first span length on the second path. Empty
returns (1,0). This establishes key offset zero and explains why a wrapped
pivot can beat a later duplicate. Duplicate reachability is unknown.

The seven .text E8/E9 candidates are calls confirmed by linear decoding
from enclosing FDE starts. At 0x5a32891 the caller rejects AL bit 0 or
RDX >= length. Parent instructions.tsv shows the single wrap, +24 value
base and +16/+24 numerator/denominator accesses, hence slot +40/+48.
The safe adapter models valid sorted rings only. Tests cover all lengths
and heads for capacities 1..16, 14 queries per geometry, distinct values
for duplicates, unsigned key ordering and selected versus unselected NaNs.
These exercise authored Rust only. Fourteen Rust tests and six parent
Python tests passed.

Runtime logs: [offline.log](offline.log) includes complete helper bytes,
caller excerpts, two independent object builds, relocations and controls.
[tests.log](tests.log) covers the crate. No captured execution.

## Proposed registration and limits

One foundation window for locate, a specialization of alloc VecDeque
binary search. Source body SHA-256
`a84b18832dfd29600191e7b4fcb0298a5bbe48ab27d917e67b2ffabe8518e0f1`,
target `348ec8325fec63a411e499eb7acc0d319722580c63987e7e5091a06aa9d02733`.
444/459 raw bytes equal. Five four-byte R_X86_64_GOTPCREL fields at
+0x44,+0xb4,+0x108,+0x171,+0x19c resolve to slot 0x64dfb50 using
GOT address minus next PC. The target GLOB_DAT names memcmp@GLIBC_2.2.5.
459/459 after resolution, no other masks. Wrong slot and all 459 one-bit
mutations rejected. Actual libc implementation, computed callers, original
type names, adapter code identity and whole component remain open. No
gate requested. Next trace the collector key iterator at 0x5138730.
