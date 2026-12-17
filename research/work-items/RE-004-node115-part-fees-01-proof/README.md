# RE-004 #3913 · fee point selection after classification

Linux AMD64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The file `base` identifies the tested parent. The earlier
[point packet](../RE-004-node115-fee-point-classifier/README.md) ends at the
numerical class. This extends that projection to the local failure retained
by one kernel call and the serial caller's stop predicate.

## Observations

All addresses below are ELF VAs. The verifier parses three actual .eh_frame
entries and decodes their full ranges with Capstone x86-64 Intel syntax.
It checks direct jump destinations against instruction starts within each
range. See raw.log for selected bytes, operands, xref and counts. This check
does not establish reachability of every row or indirect call targets.

* In 0x3ebfdb0..0x3ec0251 the serial path initializes EAX to 2 at 0x3ebfe5f.
  The call at 0x3ebfefa passes RSI = RSP+0x98 with the shared pointer,
  selected bound and direction at offsets 0x28, 0x30 and 0x38. The bound
  comes from +0x30 or, for direction zero, +0x28 of the adapter object.
  Quantity instead arrives in RDX after the addition at 0x3ebfe95.
* In 0x3876290..0x3876b72 the pass block at 0x38766c8 copies the prior
  72 bytes. The failure branches produce R10 tags 0 for both negative
  products and 1 for negative net or the magnitude limit. At 0x3876a20
  only tag 2 in the prior record or direction bit 1 permits consideration.
  SETA/SETB and CMOVNE compare candidate R13 against observed RAX unsigned.
  A strictly preferred candidate takes LOCK CMPXCHG at 0x3876a5d. Failure
  feeds updated RAX back to 0x3876a40. Equality bypasses the write and
  falls through 0x3876a6a to accept. The new record starts with R10 at
  0x3876aaf, the retained record with RCX at 0x3876ae6.
* The caller tests returned tag and direction at 0x3ebff44, exits for a
  nonempty low-direction result, otherwise reads the bound again at
  0x3ebff5d. JB (low) or JA (high) exits on a strictly better shared
  value. Equality alone does not end iteration. Range exhaustion is separate.

## Interpretation and limits

For direction bytes 0 and 1, Lower prefers smaller unsigned bounds and
Higher prefers larger. Pass represents an empty local record. Retaining the
specific Rust class tracks the provenance of the chosen failure payload,
since its tag alone cannot distinguish all four cases. This assumes normal
formatting and cleanup returns, valid frames and the original numerical
premises. Relaxed atomics model only the numeric word. Local payloads are
never published. No native memory-order claim, diagnostic ownership,
split/join scheduling, full traversal, global winner or runtime equivalence
is established. Next check the split-path merge against the serial model.

The no_std library has no external dependencies. Its std driver handles
TSV validation and output. Neither previously selected failures. The first
attempt to extend lib.rs invalidated its earlier packet digest in make verify.
That edit was reverted. The independent selection.rs module consumes the
existing Classification type via the Cargo integration test and offline
probe. It is not exported by lib.rs or invoked by the driver. No graph change.

## Evidence

From the repository root on Linux x86-64 with Rust 1.95.0, run

```sh
p=research/work-items/RE-004-node115-part-fees-01-proof
s=src/node115-fee-point-classifier
make doctor
export CARGO_TARGET_DIR=$PWD/work/fees-target CARGO_BUILD_JOBS=2
cargo +1.95.0 test --offline --locked --manifest-path "$s/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path "$s/Cargo.toml" --release
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" | cmp - "$p/raw.log"
make verify
```

tests.log retains Cargo test lines in debug then release order. The verifier
builds only independent Rust with rustc -O. The static reference combines
manually traced tag flow with decoded condition codes and subtraction flags.
It checks 2 directions × 5 prior × 5 incoming × 5 candidates × 5 initial
bounds and five independent post-call observations per result. Inputs include
both sides of bit 63 and unsigned endpoints. Some combinations are synthetic
local states. The in-memory JNE to JE corruption at 0x3876a6a changes 300
rows. The integration tests separately script failed exchanges followed by
loss, equality or retry success and feed real classifications into selection.
No captured code runs. No compiler identity, normalization or new byte credit.
The two kernel/adapter leads remain partial. The overflow hook at 0x4524e40
already has a foundation window and is context only.
