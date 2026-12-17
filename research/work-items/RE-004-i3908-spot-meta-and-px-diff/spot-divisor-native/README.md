# RE-004 #3908 · Spot divisor through the native tick lookup

Assets, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision a3e3ccbd0a27effdcf2ae811036924d69a4e0261. MIT Rust.
Static comparison plus execution of independent Rust only.

## Reproduce

From root with work/ present, rustc 1.95.0 and Python with Capstone

```sh
P=research/work-items/RE-004-i3908-spot-meta-and-px-diff/spot-divisor-native
python3 -B "$P/check.py" >work/spot3908.log
cmp work/spot3908.log "$P/offline.log"
(cd "$P" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked -q --manifest-path src/node115-assets/Cargo.toml
```

## Evidence

Change types: non-ui
Test results: 24 asset tests passed. Two identical standalone object and
executable builds. 102,436 outcomes matched the RE-001 static models.
Runtime logs: offline.log records flags, hashes, raw bodies, relocations,
negative checks and streams. See ../metadata-ticks/comparison.log for
the instruction listing and comparison of the twins.
Proof of change: the previous relative price harness had an opaque
divisor. Here the compiled divisor actually calls the reconstructed
lookup. check.py projects the first three reserved words at +24 into
a second Vec and preserves the table at +72. The generated metadata
rlib uses the earlier hash chain with the probe address kept live in
the fixture. An exported used static gave a 181-byte tick via GOT probe.
The fixture reference restores the 180-byte object match after six
placements. The local spot GOT entry resolves to tick and rejects a
one-bit redirected operand.

ELF VAs. Calls at 0x2891d93 and 0x5a010a3 lead to complete FDEs
[0x2892150,0x28923f0) and [0x5a01310,0x5a015b0). Each calls through
0x64e6a78 to 0x3d1a200 before reading token records. Both return
nonzero overrides directly. Otherwise quote +73 minus base +72 in
344-byte records caps the five-digit scale by a checked power of ten.
An unrepresentable power leaves the scale unchanged. Field names
and Rust types are inferred. Panic sites map by operation and source
line, excluding panic payload identity. The helper shadows the second
pair check on these immutable inputs.

## Results and limitations

All 65,536 byte pairs at u64::MAX plus 48 prices across every nonnegative
difference with empty, singleton hit and singleton miss indexes, and
36 malformed or bypass cases. 69,764 values, 32,642 subtractions that
underflowed, six absent tokens, 24 invalid pairs. Changing the threshold
to 100001 incorrectly returns 1 at 100000 where the model gives 10.

Two extent mismatches, 659 vs 672 each. Zero raw or normalized matches,
no masks, padding or aligned credit. First differing branch displacement
after the tick operand starts at +45. Upper comparisons and checked
power overflow branches differ. Controller may record both as extent
mismatches only. No new matched registration or gate. Multirow tables
remain separately tested in ../tick-linked-chain. Next replace the
opaque call in both relative pricing paths and inspect the linked edges.
