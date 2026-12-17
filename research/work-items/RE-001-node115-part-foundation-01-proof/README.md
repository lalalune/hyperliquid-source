# RE-001 #3906 · foundation-01 · #115 latency call order

Linux x86-64 artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

Change types: non-ui

Proof of change: src/node115-latency-pair/lib.rs previously accepted only
post-provider pairs. New project_sample handles the raw guards and lazy
provider order after the clock read. The no_std library stays dependency-free.
input_only_driver.rs remains a two-lane scalar client. The frozen rows and
tests/adversarial.rs exercise scalar outputs. probe.rs links the real
node115-packed-date-difference library to check the missing composition.
No new Cargo edges or original type/ABI assumptions are required.

Test results: Run from repo root with work/ present. The submission identifies
the tested commit. Both rustc 1.95.0 optimization levels match 550 synthetic
traces each, including provider operands, observer order and binary64 bits.
Four Cargo tests pass.

Runtime logs: [offline.txt](offline.txt) contains static decode, Rust trace
hashes, samples and mutation output. D denotes a difference call, O the
first observation and S the second projection followed by the saved bits.
[initial-mismatch.txt](initial-mismatch.txt) retains the first failed check.
The initial reference treated 0xfffffff0 as ordinal 365. Bits 4..12 give
511. The revised matrix keeps that case and adds 0xfffff6d0 for 365.

```sh
p=research/work-items/RE-001-node115-part-foundation-01-proof
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-latency-pair/Cargo.toml --target-dir work/f01target
python3 "$p/verify.py" >work/f01replay
cmp "$p/offline.txt" work/f01replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observed control flow

The verifier reads two .eh_frame records with CIE zR encoding 0x1b, checks
complete body digests and instruction boundaries, and resolves three selected
incoming calls via 0x64ebbc0. At 0x51c9a9f a zero anchor dword exits. At
0x51c9ac6 only BPL from EDX controls the first lane. SETL, SETB and JAE
compare signed date then unsigned seconds and fraction. Earlier anchors
route +0 to 0x51c9b84 without 0x51c9b20. Equality takes the difference call.
The second difference at 0x51c9b95 uses finish and the anchor copy.
Both resolve through 0x64e0fc0 to 0x162a290. This callee discards four low
date bits when deriving the ordinal. Thus anchor [17,120,1] against
[18,0,0] bypasses subtraction even though provider day numbers coincide
and subtraction alone would give a positive delay. Against [16,200,0]
the provider runs and the delay floors to zero. The two zero outputs
cannot distinguish these edges without call traces.

## Interpretation and limits

The static reference uses the restricted years -1 and 0, table entries
399 and 0, exact integer nanoseconds before the nonnegative split and
the finite projections from RE-014-node115-latency-pair-rust. It builds
on RE-001-node115-latency-projection and RE-014-packed-date-difference-115.
The date boundary denotes either JE to 0x162a41e, represented by an error
in the probe. Altering the decoded SETL at 0x51c9af6 to SETB in memory
changes 61 reference traces against unchanged Rust. No captured execution.
Raw dates and flag patterns need not be reachable. Observer effects, clock,
unwind, record persistence and the wider sampler remain outside this API.
The existing 545/573 and 399/411 registered comparisons are unchanged.
No new identity window, normalization or gate credit.
