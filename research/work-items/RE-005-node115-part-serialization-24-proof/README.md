# RE-005 #3907 · serialization worker 24 · u64 and 32 opaque bytes

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Logged base 9878560a2cbe8d5243df253037a08aae046fe9cd. Replay on
9ec5f780ecdb112366fdb99e1096568d990782c7 plus this change matched.
All addresses are ELF virtual addresses, ranges half-open.

## Question and prior evidence

How does a scalar error interact with a following fixed-width field and a
decoded-size limit? src/node115-u64-reader-state/lib.rs previously exposed
scalar and four-word reads. Its probe.rs checks those against frozen rows,
and tests/adversarial_115.rs checks scalar edges. The no_std library depends
only on core. The test adapter uses std. No new Cargo inputs.
RE-005-node115-u64-reader-emulation exercises a different crate and stops at
one or four words. RE-005-node115-serialization-u64-key32-decode-from-slice
established the caller's code shape. This adds decode_u64_bytes32 and
tests/prefix_115.rs plus a differential check through that caller.

## Observations

The verifier parses .eh_frame independently of the index, disassembles four
complete FDEs, checks local branch destinations including both four-entry
relative tables and resolves calls through .rela.dyn. See offline.log for
instruction bytes, destinations, counts and controls. The shared x86_115
interpreter follows the actual calls with no callee stubs. Input ends at
the synthetic heap boundary. Only independent Rust runs natively.

* 0x5821720 initializes count zero, calls 0x5821250 at 0x5821760 and
  branches on tag 18. The scalar calls 0x58225c0 via 0x64e6c38 for lengths
  through eight. Both readers reach 0x5822700 via 0x64e7f78. With limit 8,
  corrupt marker ff at lengths 8 and 9 returns raw pairs (3,12) and (2,12).
* After scalar success the caller adds 32 in limited mode and tests unsigned
  above at 0x5821798 before testing remaining length against 31. At limit
  40 a lone 01 yields deficit 32. Appending 00 through 1f yields success
  with consumption 33. Changing only 0x5821799 from 87 to 83 in interpreter
  memory produces limit errors for both. The ELF stays unchanged.
* Success stores 32 bytes at output +8, scalar at +40 and initial minus
  remaining length at +48. Error comparisons use the outer tag and active
  payload only. Across 1,217 distinct inputs including every first byte,
  truncations, nonminimal encodings and trailing bytes, six limits (absent,
  7, 8, 39, 40, 41) gave 7,302 agreements and zero differences.

## Interpretation and limits

The new API returns wire order and consumption. Decoded cost is 40 even
when consumption is 33 or 41. Reader::charge stores an internal count for
the second charge where the target uses a temporary. The reader is local
and no post-call count escapes. The original names and record purpose
remain unknown. The caller subtraction panic and the slow helper's complete
nine-byte path were unseen. Valid suffix lengths cannot exceed the original
length and this scalar sends at most eight bytes to the helper.
No ABI, compiler identity, runtime or full codec claim. No normalization,
new registerable window or gate change. These FDEs already appear in the
catalogue. Static results depend on the shared interpreter.

## Evidence

Change types: non-ui

Test results: From the repository root on Linux AMD64 run the following.
Both profiles passed six tests each. The script traces compiler options
and the release tests before comparing the independent optimized library.

    p=research/work-items/RE-005-node115-part-serialization-24-proof
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    cargo +1.95.0 test --locked --offline -j2 --manifest-path src/node115-u64-reader-state/Cargo.toml --target-dir work/s24/target
    bash "$p/run.sh"

Proof of change: The new Rust entry point reproduces the caller's active
result fields, including competing errors at the 8 and 40 byte boundaries.
The verifier rejects missing rows, mismatches and ineffective controls.

Runtime logs: [Offline tests and comparison](offline.log). No captured
execution. The initial CFG checker assumed direct jumps and stopped on
the first indirect dispatch. Replay now checks both tables from ELF bytes.

## Preserved input for earlier replays

The original [src/node115-u64-reader-state/lib.rs](lib.rs-before.txt) is preserved byte for byte for the
2 prior packet manifests that pinned it. Their SHA-256 values are unchanged.
The integration check uses this snapshot for the older comparisons and
the current Rust source for the new tests.
