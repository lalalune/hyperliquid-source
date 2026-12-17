# RE-009 #3923 · ABCI ready queue drain

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Candidate for coordinator
review at **[0x5afa030, 0x5afa1ee)**. The base catalogue has no window
covering that entry and the seed catalogue supplies no inferred addresses.
No registry or gate edits.

## Evidence

Change types: non-ui

Test results: [Release test summaries](tests.txt) cover 37 parent and 2
quorum-line tests. [Offline comparison](offline.txt) includes one additional
layout test exercising both cleanup pads. Replay from the root with work/ present.

```sh
make doctor
make verify
p=src/node115-digest-reference-handoff
d=research/work-items/RE-009-node115-part-abci-04-proof
for m in "$p" "$p/quorum-line"; do
    cargo +1.95.0 test --offline --locked -j2 --release --manifest-path "$m/Cargo.toml"
done
python3 -u "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The earlier RE-017-node115-digest-reference-handoff packet
identified the logical filter. RE-017-node115-replay-budget-origin traced
the budget. The independent layout probe uses take and in-place retain
in queue.rs. The dependency-free parent expresses the row sequence via
filter/collect and leaves buffer reuse to iterator specialization. An
initial edit to lib.rs failed make verify because the RE-017 handoff
manifest pins that file. Restoring it preserved the evidence and the
original implementation passed the new test. No base output failure is claimed. All 127
masks for lengths 0 through 6 check ownership of spare capacity, row order
and payloads. The timer.rs scans feed the same queue. The path-dependent
quorum-line crate formats downstream pairs and has no other dependency.

Runtime logs: [Raw unlinked bytes, disassembly, relocations, exception data
and rejected corruptions](offline.txt). Only synthetic Rust fixtures
execute. The layout test replaces the scan and destructor boundaries, appends
a row, checks pending counts 999/1000/1001 and verifies exactly-once drops
on normal return and either single destructor panic.

## Observations

* The actual .eh_frame record at 0x13b2848 spans 446 bytes. Finalization
  at 0x548bf2d supplies state+0x3e50 and calls at 0x548bf4b. Subtracting
  1000 from tracker+0x78 with unsigned conditional move precedes the
  call at 0x5afa0a0. The queue descriptor at +0x48 resets to (0,8,0).
* At 0x5afa0f0 the cursor starts at allocation+0x88 and tests -0x68,
  hence row+0x20. After the first hole 0x5afa18e tests the next row at
  the cursor. Survivors move by 104-byte records. Both removal calls
  take row+8. The exception table has landing offsets 378, 383 and 440.
  Only the second removal pad increments the read index before the common
  tail memmove. The cleanup helper at 0x5b10e60 also walks by 104 and
  calls 0x5b0d830. All 112 instructions are reachable from entry or the
  three pads assuming resume and panic do not return.
* rustc 1.95.0 -O with ThinLTO and overflow checks emits 424/446 raw equal
  bytes, 418/418 outside seven four-byte call fields. The comparator checks
  symbol roles, types and addends and computes S+A-P at the specified link
  placements (GOT slot for GOTPCREL). All 446 bytes then match plus the
  separate 44-byte LSDA. No other masks. Re-reading mutated object files
  rejects a changed first predicate displacement, a nonzero call field and
  a corrupted landing table. An earlier single-unit -O library probe without
  ThinLTO produced 522 bytes. An exploratory remap helper also differed
  starting at offset 227 of 499. Neither experiment earns identity credit.

## Inferences and limits

The matching layout models the two collection descriptors as one drop unit,
the first length as the keep predicate, and the scan context as seven
references. Opaque words stand for untouched fields. The probe includes
a generic Rust queue algorithm with 104-byte rows. The production
logical ReferenceRow has a different representation. Explicit out-of-line
scan and release boundaries allow object-only comparison without linking
external implementations. Their assigned addresses, the vector destructor,
panic and unwind destinations are placement assumptions checked against
target edges. No callee identity, exact original types, unwind CFI identity,
timer admission, full replay, checkpoint compatibility, root correctness or
whole-node equivalence follows. No captured execution.
