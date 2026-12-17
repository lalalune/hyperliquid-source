# RE-009 · #11359 · Reduce clocked action queues and nine delayed payload layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Slot 41 (+0x40c0) stages six children at +0,+32,+64,+96,+104,+112
for 0x41ade90. The last three are two qwords and the raw bits of a
double. The first three use the ring arm in supplied allocation images.
The second and third maps use different registers from the existing
map template, so check.py verifies their two-span construction and
stride directly.

* 0x3c5be70 visits time keys and vectors at +16 in 40-byte rows.
  Vector elements are 328 bytes. 0x3d265a0 stages address +272,
  action +16, pair +256, byte +292, optional qword +0 and a 33-byte
  tagged source +293. The source variants are a 32-byte payload at
  child 0 or a 20-byte address at child 1 and the tag at child 2.
* 0x3c57ad0 visits address keys and qword values at +24 in 32-byte rows.
* 0x3c68540 visits address keys and 12-byte times at +20 in 32-byte rows.

The [enum recovery](../RE-002-node115-elf-root-enums/README.md)
identifies the 92 alternatives of 0x3714e60. For this reader check.py
follows the signed jump table at 0x79c1bc. Each selected arm adds 8 to
the payload pointer and stages both the sparse destination index and
its tag. The common tail writes tags at child 92. All discriminants
below 0x86 use fallback variant 20, outside this projection.

| logical index | payload projection after +8 |
| ---: | --- |
| 18 | one child containing an optional qword |
| 28 | raw byte, then a zero qword per occurrence |
| 35 | dword +8, qword +0 |
| 37 | dword +8, byte +12, qword +0 |
| 39 | dword +4, byte +8, dword +0 |
| 59 | qword +0, byte +8 |
| 65 | one child with an optional byte, absent for 2 |
| 84 | qword +0, nested qword tag from byte +8 |
| 91 | one qword child |

The populated test constructs all nine alternatives, repeated tags,
a skipped vector and three wrapped maps. Its expected child streams
are independent of production decoding. All 83 unsupported alternatives,
the niche route, short allocations, invalid option tags, out-of-range
indices and nonempty tree arms leave the slot missing. No action is
executed or submitted. Expanding to the remaining payloads requires
their own descriptor chains and projection tests.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-action-delayer
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
