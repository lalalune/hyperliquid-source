# RE-009 #3923 · ABCI checkpoint replay fallback stores

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence baseline `b7afab26968638c5f50e58fd5f8796fe725a398a` plus
this commit. Does the replay fixture preserve all three cached words when
the root selector invokes its fallback?

## Observations

[proof.log](proof.log) records ELF VAs, raw bytes and Capstone x86-64 Intel
disassembly. The verifier reads the CIE and both PC-relative FDE ranges
directly, decodes each body from its start and checks the four conditional
edges in the selector at 0x160bee0. Calls through 0x64dfa68 resolve to
0x5cadd50. The selector and writer load the same relocated pointer to
0x6500098 in .bss. Within the straight-line suffix starting at 0x5cae39b,
0x5cae3ae shifts RDX's copy left one bit with SHLD from R13. At 0x5cae3bd
SHR uses a fresh RDX copy and count 62. Each result is ORed with RDI
before its store. RAX then takes R13 before the pops and RET.

## Interpretation and scope

In src/node115-abci-checkpoint-replay-fixture/src/lib.rs the second
word receives bit 63 of R13 at bit zero and bits 0 through 62 of RDX
above it, overlaid with RDI. The last word overlays RDI with the top two
bits of RDX. The fixture formerly used unshifted ORs. The old assertions
in tests/fixture_contract.rs and the separate historical Python model in
RE-009-node115-checkpoint-replay-root-fixture repeated that error.
The latter packet stays unchanged. Only word zero is reloaded by this
selector, so selector outputs and the return value are unchanged.

The compact_local_restore.rs unit handles image coordinates and freeze
tags upstream. The library uses checkpoint discovery, digest vote
admission, support gate, reference handoff and raw history retention.
The locked build also includes staking weight comparison and startup
admission. No dependency or restore contract changed.

## Evidence

- Change types: non-ui
- Test results: Boat Linux AMD64, baseline make doctor and make verify passed.
  With the revised tests and original library both focused cases failed
  (exit 101). Both passed after correction. All 14 integration tests passed.
- Proof of change: The verifier compares the built method against the
  decoded operations using the high half of a shifted concatenation.
  All 192 single-bit inputs, zero, all ones and a mixed case matched for
  the return and three stores. Incrementing each shift immediate separately
  in memory and decoding again produced 66 and 2 differing vectors.
- Runtime logs: [before](before.log), [after](after.log), [crate](tests.log)
  and [offline comparison](proof.log) contain the raw results. Versions
  are in proof.log. Run from the repository root with assertions enabled.

```sh
p=src/node115-abci-checkpoint-replay-fixture
d=research/work-items/RE-009-node115-part-abci-03-proof
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path $p/Cargo.toml --target-dir work/part03 --test fixture_contract fallback
cargo +1.95.0 test --offline --locked -j2 --manifest-path $p/Cargo.toml --target-dir work/part03
python3 $d/verify.py >work/part03-proof.log
diff -u $d/proof.log work/part03-proof.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The focused command produced before.log with only the test diff applied
to the baseline and after.log with the library diff too. The verifier
executes only the locally built Rust probe. Register triples are synthetic.
Reachable CPUID combinations, concurrency and downstream use of words
one and two remain open. Next trace readers at offsets 8 and 16.
No compiler identity, normalization, new registered bytes or gate change.
The catalogue already lists node115-ovf-vendor-160bee0 and
node115-thinlto-5cadd50. The seed catalogue is empty.
