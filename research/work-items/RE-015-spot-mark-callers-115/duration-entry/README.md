# RE-015 #3909 • Duration entry promotion and vacant defaults

Global configuration (constants), Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 96dd4a4b73d001e83e6ce6392189e67a93ad86bf. MIT Rust in
src/node115-spot-mark-codec/src/entry.rs, unchanged Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: duration-removal could delete entries. The prior
RE-001-node115-oracle-entry-lifecycle flat model stopped at capacity.
The codec now resolves mutable entries through growth, tree insertion
and both conversions for valid sorted unique rows.

ELF VAs with exclusive ends. In offline.log the calls at 0x366fb10 and
0x38bacbc pass return storage to 0x3cc83c0..0x3cc87a2 and then pass
that record to 0x3f15c10..0x3f15db0. At 0x3cc83e4 negation overflow
identifies the tree sentinel. Unsigned length below 32 converts it via
0x3dac1e0 before lookup (see duration-removal). The previously matched
0x45511c0 deque search returns zero in RAX on a hit. JE at 0x3cc8516
skips promotion even for full storage. On a miss JBE at 0x3cc8521
keeps lengths through 63 flat. Otherwise 0x387e760..0x387e902 takes
the old deque and calls 0x3dcbe40. Only lengths 2..20 call 0x4370010.
Promotion uses the indirect sort at 0x387e8ca (see duration-promotion-sort).
The caller installs the sentinel and three map words at 0x3cc8663,
then uses the same 0x35bf930 tree search as a large initial tree.

Tag 3 returns existing storage at node + 32*i or wrapped slot +16.
Other tags stage 0x4024000000000000 and two zero markers (+8,+20).
Tag 2 calls 0x4548aa0, other vacant tags call 0x3706d00. The existing
registry identifies those as VecDeque insert_mut and BTree VacantEntry
insert_entry. We infer logical preservation through collection, and
represent zero time markers as absent per duration-wire. No claims
about inactive bytes, tree shape, malformed input, allocation or unwind.

## Reproduce

Root with work/ present. Python 3.12.3, Capstone 5.0.7 detail, rustc
1.95.0. Only the independent Rust runs. No target execution.

~~~sh
p=research/work-items/RE-015-spot-mark-callers-115
m=src/node115-spot-mark-codec/Cargo.toml
cargo fmt --manifest-path "$m" --check
cargo test --offline --locked --manifest-path "$m"
cargo clippy --offline --locked --manifest-path "$m" --all-targets -- -D warnings
for x in duration-entry duration-ring duration-removal duration-tree-wire duration-wire; do
  python3 -B "$p/$x/replay.py" | cmp - "$p/$x/offline.log" || exit 1
done
(cd "$p/duration-entry" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

Test results: 14 tests passed. Earlier replays changed only three lib.rs
hash lines. Two rustc --edition=2021 -O builds agree with the static
branch and wire model for 13,068 cases, 13,382,112 bytes. Sizes 0..65,
all hits and gaps between odd Mark identifiers including both ends,
tree, contiguous and wrapped deque. Compare old duration, backing and
compact mpcg after mutating the returned reference. Reject 39,204 flips
in duration, backing and final wire byte.

Runtime logs: tests.log and offline.log include complete entry, resolution
and promotion disassembly, selected caller slices and sample hashes.
No compiled identity, masks, new registration or gate claimed. Next
isolate the deque collection helper at 0x3dcbe40 for comparison.
