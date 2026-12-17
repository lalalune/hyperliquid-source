# RE-008 #3928 | Staking history cutoff and inclusive lookup

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ae62cc0d2ab23632ba94ab1ded44ef1940450a32. Previously the caller
had to supply an already selected epoch. The new Rust module
src/node115-staking/src/snapshot/history.rs resolves the key and borrowed
value for both stores. This is a different operation from the exact
consensus snapshot lookup in SnapshotStore.

## Reproduce

From repository root run
`bash research/work-items/RE-008-node115-staking-crate-map/stake-history-cutoff/replay.sh work/history-repeat`.
Compare comparison.json and *.hex with the packet. The log records versions,
flags via replay.sh, source and lockfile hashes, static extracts and tests.
Only local Rust builds and offline checks execute.

## Evidence

ELF VAs, full FDEs in offline.log. Delegation at 0x3c35145 reads through
the returned key pointer at 0x3c35160. Peer jailing at 0x3c3c55d passes
the value in RDX onward. Both supply state+0x48 and the word at +0x80.
At 0x3be6f57 the anchor comes from history+0x20. The unsigned subtract,
borrow branch and carry-select through 0x3be6f78 saturate anchor+2000.
Below that boundary 0x3be6f8d selects anchor. Otherwise 0x3be6f86
floors clock minus 200 at anchor. Units and field names remain inferred.

0x3be7017 chooses a wrapped slice. Both unsigned searches end with
SBB against -1 at 0x3be70a1 or 0x3be71c1, counting equality. 0x3be713d
backs up 80 bytes and 0x3be7141 forms value at key+8. RAX zero denotes
absence even when RDX is nonzero. In the alternate tree path 0x35c1a40
takes the inclusive upper edge on equality at 0x35c1ab3 and 0x35c1b6f,
including descent through the four offsets at 0x797cec. 0x3be7167
through 0x3be7173 recover the previous entry using key stride 8 and
value stride 72. The Rust projection assumes unique sorted keys.

## Implementation and comparison

Change types: non-ui
Test results: 86 crate tests and 12 Python checks passed, including another four Rust tests. Baseline make doctor and make verify passed. make catalogue-check reported stale shared README.md.
Proof of change: check.py decoded the two cutoff constants, modeled unsigned flags and compared linear predecessor results with optimized Rust over 8192 histories in both forms, including 5126 wraps, misses, equal keys, sparse and saturated boundaries. All 20 single-byte pin mutations rejected.
Runtime logs: offline.log and comparison.json include target and compiler measurements.

## Results and limitations

Controller candidate 0x3be6f50..0x3be71fc, first-party staking lookup,
shared.hex offset 0, 644 bytes versus 684, extent-mismatch only.
One unmatched body. The second build agrees. The 956-byte inlined
alternative is also unmatched. No masks. body.rs instantiates opaque
72-byte values and adds a second range consumer to expose a shared
BTreeMap::range. That dependency includes an empty-root check that is
in the target caller, so its boundary differs from 0x35c1a40. No helper,
relocation, native layout or component gate credit. Next connect the
resolved row and its own optional cap to membership and jail voting.
