# RE-004 #3908 · Multirow fixed ticks through both relative callers

Assets, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base eb3d78b152c58d0eb83c895b2167aec212a74a20. MIT. Static target
analysis, execution of independently reconstructed Rust only.

## Reproduce

From root with work/ present. Python 3.12.3, rustc and Cargo 1.95.0,
GNU binutils 2.42. offline.log includes build options and source hashes.

```sh
P=research/work-items/RE-004-i3908-spot-meta-and-px-diff/multirow-relative
python3 -B "$P/replay_chain.py" >work/multi3908.log
cmp work/multi3908.log "$P/offline.log"
cargo test --offline --locked -q --manifest-path src/node115-assets/Cargo.toml
rustfmt --edition 2024 --check src/node115-assets/tests/indexed_spot.rs
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Test results: 25 asset tests including the new eighth-group test.
32,256 rows × three implementations = 96,768 expected outcomes.
Runtime logs: tests.log and offline.log. Stream hashes include all
returns and failures. The two driver builds share a locked release
assets crate. The standalone object and executable hashes repeat.
Proof of change: ../relative-spot-native exercised only empty and
singleton tables. Here the crate's indexed_relative_price and both
native-layout Rust callers process the same 128-bucket tables.
Every group is reached using each of 16 synthetic seed pairs. The
oracle uses RE-014 instruction-derived token hashes, the bit-mask
lookup in ../fixed-tick-index and the RE-001 divisor model with
binary64 ratio rounding from ../relative-spot-native.

## Implementation and comparison

All addresses are ELF VAs. The 326 and 321 byte callers at 0x2891cb0
and 0x5a00fc0 match after ten placements each. Both linked call sites
lead to 0x18380, whose tick slot 0x5b3f0 resolves to 0x199d0. The
#115 counterparts 0x2892150 and 0x5a01310 use 0x64e6a78 to reach
0x3d1a200. We follow the actual linked rel32 edges from tick to
digest, probe, and from digest to the shared SipHash writer.

| #115 | Local | Bytes | Object comparison |
| --- | --- | ---: | --- |
| 0x3d1a200 | 0x199d0 | 180 | six placements |
| 0x3ed2180 | 0x19750 | 244 | eight placements |
| 0x47172c0 | 0x19850 | 371 | one placement |
| 0x45927a0 | 0x191d0 | 471 | raw equal |

No masks outside compiler relocations. The linked comparison checks
the direct destinations and preserves all nonrelocated bytes. Panic
relocations in metadata.o are checked by operation and placement,
without claiming payload identity. A generic fixture failed the
metadata object extent check. A borrowed callback keeps the actual
fixture constructor in that crate. RandomState layout is inferred
only for this pinned build. The backing allocation includes the
reverse buckets, all controls and a repeated group. All inputs have
a reachable empty, including those with out-of-range row indices.

## Results and limitations

Each implementation produced 15,360 values, 768 decimal underflows
and 16,128 bounds failures. Panic sites identify classes in the two
native-layout projections. A group with an empty at lane one can
still return a hit at lane 14. Corrupting lane 15 after that hit
has no effect. Replacing the hit with a nonkey exposes the corrupt
bucket. Removing both exposes the decimal subtraction on a miss.
The new asset test fixes this order for seeds [1,2], token zero,
hash 16908228321739306001, eighth group start 81. Also rejected
redirected tick, metadata operand changes and 842 hash byte changes.

The divisor remains 659 vs 672 bytes for each twin. No new registry
credit, full object-layout claim, panic equivalence or gate. Next
compare the perpetual caller pair's metadata handoff and decimal cap.
