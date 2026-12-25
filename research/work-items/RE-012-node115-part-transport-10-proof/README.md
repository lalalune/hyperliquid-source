# RE-012 #3911 transport 10 · buffered H2 EOF on #115

Linux AMD64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base `b4817022ae0737c414368847ad8a44fc441a6828` plus the source hashes
in offline.log. Independently authored MIT Rust and Python.

## Evidence

Change types: non-ui

Test results: From the checkout root run the following. The first verifier
prints disassembly and runs cargo +1.95.0 test --offline --locked -j2
--manifest-path src/node115-h2-framing/Cargo.toml. All ten tests passed.
The final JSON in offline.log is the earlier packet replay, including archived
builds. Only the Cargo tests here are fresh Rust runs.

```sh
p=research/work-items/RE-012-node115-part-transport-10-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B -O research/work-items/RE-012-h2-framing-115/verify.py
make doctor
make verify
```

Proof of change: The existing dependency-free lib.rs projects adjusted_cap,
h2_limits and a single decode. Its four tests and three adversarial tests
cover scalar bounds and framing but leave the caller's EOF policy open.
The earlier RE-012-h2-framing-115 packet pins lib.rs. New src/eof.rs is a
standalone extension compiled by tests/eof.rs via path, outside the pinned
library exports. It uses that actual decoder. Tests cover every incomplete
prefix of a ten-byte frame, completion from each prior state, a complete
frame followed by one stray byte, and announced lengths 16384/16385.
A caller stops on End and removes only the returned consumed count.

## Observations

The seed catalogue is empty. The verifier reads both 760-byte ranges from
actual .eh_frame entries at 0xcb91d4 and 0xcc9864, decodes every byte and
checks local jump destinations. Both readers already have partial compiler
comparisons in PROGRESS. This extends semantic coverage only.

Addresses below use reader B at 0x1716c60. Subtract 0x17c580 for reader A
at 0x159a6e0. The six indirect decoder sites resolve through RELATIVE
0x64e0c00 to 0x5cff0b0. On a successful zero-count read with +1c8 clear,
0x1716e12..0x1716e70 sets +1c8 and +1c9 and takes the +1c8 path to
0x1716cbe. The same call is reached on readable EOF reentry.
Use the prior CONTRACT.md decoder assumptions about stable buffers and
returning helpers. The decoder zeroes both result words at 0x5cff4ab
on NeedMore and writes tag one via 0x5cff371 on excessive length.

* The tag-one branch at 0x1716cc9 falls through to set +1ca and return
  (1,0,error). Otherwise a nonzero second word goes to frame output via
  0x1716d42 without clearing readability.
* With both words zero, 0x1716d92 compares remaining length at +1b0 to zero.
  Equality clears +1c9 and returns tag zero via 0x1716f3c. Nonzero length
  supplies 0x28 and the 25 bytes "bytes remaining on stream" to 0x5c700a0
  through slot 0x64e0750, then jumps to the same error latch.
  The literal VAs differ, 0x46619e and 0x47d1fa.
* At reentry with +1ca set, 0x1716c7d clears both +1c9 and +1ca in one
  word store and returns tag zero without another decode. Inverting JE to
  JNE in each in-memory copy at 0x159a81a and 0x1716d9a preserves instruction
  boundaries but fails the edge check. No artifact is modified.

## Interpretation and limits

EOF, readable, error latch, End and BytesRemaining are inferred names for
these observations. The model starts at readable EOF with a reachable H2
state and ends at the first tag zero. It distinguishes truncated input from
a decoder error even when both leave bytes. No subsequent read, wakeup,
error object layout, allocation, header validation or socket effect is modeled.
Static branch checks and synthetic Rust tests are separate evidence. No
captured execution, new byte registration candidate, exact build or gate claim.
