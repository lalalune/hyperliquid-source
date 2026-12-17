# RE-005 #3907 · Node #115 Gossip address-vector Boolean error

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5b43092ef2a0c940c8779189425159777cd00627` plus the Rust files hashed
in offline.log. MIT.

## Evidence

Change types: non-ui

Proof of change: The standalone no_std + alloc decoder in src/lib.rs retained
the error category alone. src/probe.rs reported identical `bool|7|13` for
0100010203040207 and 010001020304ff07 on base (mode 1, initial 0, limit 32).
The new src/diagnostic.rs adapter
uses the consumed prefix's last byte only for Error::InvalidBool. The
examples/bool_detail.rs Cargo example shows that byte for hex lines on stdin.
The adapter is compiled by the example and tests. It is separate from the
public library because the original packet pins lib.rs, probe.rs and Cargo.toml.
An initial in-place change failed make verify on the pinned lib.rs hash and
was discarded. The original public API and probe are unchanged. Only the local
node115-u64-reader-state 0.1.0 reads count and scalar. The separate bincode-fork
decoder already carries InvalidBooleanValue and receives no new credit.

Runtime logs: offline.log contains the raw static comparison and Rust results.
The prior RE-005-gossip-address-vector-115 packet supplies the count,
refund, tag and fixed-field context. This check starts after response tag 1.

## Observations

ELF VAs, no masks. The verifier parses five actual .eh_frame entries at
the indexed offsets, checks full linear instruction decoding and internal
direct jump destinations, then checks selected data flow and branch targets.
At 0x4de621e the RIP-relative LEA supplies 0x5aaa460 in RDX to the
0x4de622a call of 0x58251a0. R14 saves that pointer for 0x58252cc.
The element loads the byte at fixed start +4, commits cursor and length,
then branches unsigned above 1 at 0x5aaa585. That edge bypasses the scalar
call. CL becomes 8 and 0x5aaa5f3 writes BPL at output +1 before 0x5aaa618
writes CL at +0. The same branch and stores occur in 0x26e5710.

The vector's non-0x12 path copies element +1 from stack +0x21 through
+0x40 to vector +1. The overlapping second block begins at +0x4f and
cannot overwrite that first byte. The 0x232cd90 copy agrees on this path.
At 0x4de62b2 the wrapper reads stack +0x11 and stores its low byte at
output +9 via the dword store at 0x4de62bd. AL goes to +8.

## Interpretation and limits

These stores support an invalid Boolean diagnostic with the original octet.
Only active fields are projected. No padding, native ABI, allocation failure,
whole wrapper, twin caller linkage or compiler identity claim. All four
assigned FDEs already appear in the catalogue. No new registration or gate.
No captured code executed. The static comparison checks selected instructions,
without simulating the entire decoder.

Test results: Run from root with Python 3.12, Capstone 5.0.7, pyelftools 0.32
and Rust 1.95.0. Nine tests pass. The replay mutates the flag in one row
across 0..255 under both projections. Rejection consumes seven bytes and
charges 8+4+1, leaving the scalar unread. The new second-row test repeats
the domain after a nonminimal tag and checks truncation and scalar errors.
Existing tests cover prepayment, count overflow, records and Peers limits.

```sh
p=research/work-items/RE-005-node115-part-serialization-03-proof
python3 "$p/verify.py"
cargo +1.95.0 test --manifest-path src/node115-gossip-address-vector/Cargo.toml --target-dir work/s03/build --locked --offline -j2
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`make doctor` passed. `make verify` failed before edits during packet checks.
Boat's initial fast-forward timed out, leaving a mixed checkout including a
zero-byte research/work-items/RE-009-node115-part-abci-07-proof/verify.py
that disagrees with its manifest. The stale checkout differences were saved in a local stash during
sync. The original verification failure does not establish a clean-main failure.
Rerun make verify after checking the packet manifest.
