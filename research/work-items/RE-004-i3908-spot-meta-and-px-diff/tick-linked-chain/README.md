# RE-004 #3908 · Does the linked spot tick lookup use the matched writer?

Assets, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c0fbb99326e1f2aea8b59765c9c11af639b38cd4. MIT offline harness.
Observed addresses, inferred metadata types, synthetic input only.

## Reproduce

From repository root with work/ present

```sh
P=research/work-items/RE-004-i3908-spot-meta-and-px-diff
python3 -B "$P/tick-linked-chain/linked.py" >work/linked3908.log
cmp work/linked3908.log "$P/tick-linked-chain/offline.log"
(cd "$P/tick-linked-chain" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/indexed-spot-pricing/replay.py"
```

## Evidence

Change types: non-ui
Test results: two byte-identical builds, 38,928 hash and lookup pairs,
36,750 pricing regressions. Standalone rustc 1.95.0, no Cargo graph.
Runtime logs: offline.log includes tool versions, flags, source and
stream hashes, linked addresses, full bytes and all fifteen destinations.
Only independently compiled Rust executed.
Proof of change: ../tick-hash-chain established object placements.
This replay joins that source to ../tick-native-layout/run.rs and
verifies the actual executable before testing it. The pinned test
assumes RandomState is two unrestricted u64 fields. It supplies both
words directly and checks their order via complete returned hashes.
This representation is private to the toolchain. Do not rely on it
in portable library code.

The linked tick at 0x17790 calls 0x16d70 and 0x16c70 directly.
The former calls 0x175b0. Their corresponding original ELF VAs and
complete .eh_frame lengths are 0x3d1a200 (180), 0x47172c0 (371),
0x3ed2180 (244) and 0x45927a0 (471). One raw match, three
relocation-only, zero unmatched. All 1,266 bytes agree after resolving
three direct calls, six panic slots and six file records at original
addresses. No other masks. Every local GOT destination resolves to
the intended panic symbol. The six local tick.rs locations differ from
the original files and coordinates and are mapped individually by site.
Each of 15 independent linked displacement changes was rejected in
memory without launching the corrupted image. Object controls also
replayed. See ../tick-caller for original path and slot attribution.

## Results and limitations

RE-014 static instruction interpretation supplied 1,622 distinct
seed/token triples and expected hash words. At each of eight triangular
group positions in 128 buckets, vary the matching lane across triples.
Earlier groups contain deleted markers. The terminal group contains
same-tag collisions and an empty. The bit-mask oracle in
../fixed-tick-index independently checks the configured outcome.
Observed 12,976 hits, 12,976 misses and 12,976 usize::MAX row failures
at local 54:28. No malformed pointers or unterminated tables tested.

No new registration beyond the earlier caller proposal. Keep dependency
credit separate. No gate, allocation ownership, original panic body
identity or whole-ELF claim. Next compare a complete upstream pricing
caller including the indirect tick slot at 0x64e6a78.
