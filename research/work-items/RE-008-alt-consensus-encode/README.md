# RE-008 · Consensus block, certificate and signature encoders (#3926)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
At e1b0f8535 the Wave 8 and 9 consensus Encode comparands still had
166 unresolved fields in 29 FDEs. The question was how to distinguish
three writer specializations even when Rust emits the same unlinked code.

## Evidence

* Recompile the two existing consensus_encode.rs units with rustc 1.95.0.
  Each unit uses its original single-object flags, edition 2021, opt-level
  3, checked overflow, PIE and LTO off. Verify the prior source digest,
  ELF relocation type, width, offset and addend against the registered
  census. Match actual unwind endpoints. The earlier ABI models leave
  out-of-line callees opaque. This test makes no claim about their bodies.
* The three 41-byte L1Map dispatchers have identical source hashes.
  Decode every FDE starting in [0x51ff410, 0x52014f0) and
  [0x58263c0, 0x5827e70) with Capstone. Six ordered direct-call sequences
  uniquely select the quorum certificate and timed trees. Three more
  select the timed queues. In particular, the buffer queue writes length,
  round, signature and reserve, while the certificate queue lacks the
  second compact call. Several queues have that shorter sequence, so
  the latter use existing certificate queue assignments.
* Disjoint peers at 0x4fb5ae0 and 0x4fb5ce0 load the shared zero and one
  tags. Check their values against the rebuilt object. The size writers
  at 0x5826b20 and 0x5826c70 agree on write.rs 78:9 and the overflow GOT
  slot. Three other writers agree on reserve.
* The field ordering, writer modes and remaining helper addresses rely
  on prior ABI and catalogue assignments. Earlier observations informed
  those choices. Some compiler stand-ins share a symbol, so the role
  depends on the field as well as the writer. Replay constructs all
  placements before comparing the selected bodies. Each displacement
  uses the destination minus the end of the four-byte field.

All 7,540 compiler bytes match after placement, up from 6,918. Each
of 166 field mutations and 29 opcode flips breaks equality. Clearing
the fields restores each unlinked object. The tests reject missing and
ambiguous helper matches and check all three dispatch pairs. No masks,
new coverage extents or gate changes. Whole-node identity remains open.

## Offline replay from the repository root

```sh
python3 -B research/work-items/RE-008-alt-consensus-encode/replay.py
python3 -B -m unittest -v tests/test_alt_consensus_encode_115.py
(cd research/work-items/RE-008-alt-consensus-encode && sha256sum -c MANIFEST.sha256)
```

The replay uses pyelftools 0.33 and Capstone 5.0.7 locally. See offline.log
for Rust and Python results. The historical Wave 9 source verifier on
f451f3776 reported an overlap with a later heartbeat Location census.
Upstream 2f27b59d9 updated the verifier. Both Wave 9 checks now pass.
