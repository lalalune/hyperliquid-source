# RE-004 #3908 · Perpetual tick selection across both codegen units

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7ab5deb68d903bb7235180acc2a1486ffa7a7a61. MIT, independent Rust.
Only the reconstruction runs. No Cargo dependencies or lock changes.

## Reproduce

From root with work/ present, rustc 1.95.0, Python and Capstone as logged

```sh
P=research/work-items/RE-004-i3908-spot-meta-and-px-diff/perp-divisor-native
python3 -B "$P/prove.py" >work/perp.log
cmp work/perp.log "$P/offline.log"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Runtime logs: offline.log has compiler flags, two identical builds, ELF
section hex, object relocations, target bytes and per-body JSON results.
Test results: 12,298 compiled cases with 11,958 expected caught failures.
Proof of change: metadata-ticks reported an exploratory 510 vs 507.
That source/build combination was not archived there. Preserve that negative.
The reproducible projection here measures 497 vs 507 at both .eh_frame
ranges [0x2891f50,0x289214b) and [0x5a01110,0x5a0130b). Direct calls at
0x2891ee3 and 0x5a00f53 resolve to those starts.

## Implementation and comparison

The static check follows all ladder blocks from +1, including each shifted
unsigned threshold, first inclusive compiler comparison and the target's
shared increment for the last six partitions. Exit offsets +0x14c and
+0x153 differ by seven. Both cover u64 with identical 16 intervals.
From there the divide by 10,000, remainder bound, PDI comparison and row
load (32-byte stride, +29) agree bytewise except three short branch
distances crossing the precision guard. The target compares zero-extended
size against seven before subtraction. Rust branches above six using the
subtraction flags, saving three bytes. For 0..6 both reach the same
zero flag, ESI=size-6 modulo 2^32, EAX=size, EDX=1 and RCX=scale.
The power, minimum and return instructions then agree, with bits 0,1,2
selecting factors 10,100,10000. The unreachable overflow fallback is
retained. Failure edges reach perp_meta.rs lines 163 and 287 via slots
0x64df830 and 0x64df848. Panic internals and source locations in the
compiled probe remain separate.

The decimal-length oracle covers threshold neighbors, all 256 precision
bytes, wrong PDI, missing row, namespace boundaries and u64::MAX ID.
Flipping bit zero individually in every byte rejects 493/497 and 503/507
per pair. REX.B on four accumulator-immediate comparisons is ignored by
the decoder. These controls test the structural comparison.

## Limits

Controller candidates are first-party extent-mismatch only, section offset
zero, no masks or aligned credit. No whole-module gate. Unused layout
fields are opaque. Next verify both complete callers linked to this body.
