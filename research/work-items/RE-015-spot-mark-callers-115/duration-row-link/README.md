# RE-015 #3909 duration row collection through tree construction

Component constants, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3a28c05b653df4731d29f2e145fd7b7135cdf90d. MIT, adapted from
duration-promotion-link using duration-recursive-sort object extraction
and duration-flat-insert placement. Sysroot core/alloc MIT OR Apache-2.0.
Static only. No loading the temporary cdylib with its compile-only
malloc/sdallocx assumptions.

## Evidence

Change types: non-ui

Proof of change: the previous collector comparison used fat LTO in
isolation. With the same bulk.rs as duration-promotion-link, changing
only rlib codegen units from 16 to 9 takes SpecFromIterNested from 466
to 718 bytes, preserving both the caller and bulk_push. The Rust
promote export now contains the complete map collection body. Its
ELF VA counterpart 0x387e760..0x387e902 directly calls the matched
0x3dcbe40..0x3dcc10e at 0x387e78c and 0x353a200..0x353a7b3 at
0x387e835. Check both source relocation names against definitions.

The collector reads length at +24, computes 48 times length and
branches at 0x3dcbe68 for lengths up to 0x2aaaaaaaaaaaaaa. Larger
values go to handle_error. Both contiguous and wrapped copy loops
and both sized release references are included. This supports the
layout used for duration promotion in node115-spot-mark-codec entry.rs.
The four payload words are opaque and do not prove field types.

Runtime logs: offline.log includes digest, build commands, hashes,
.eh_frame ranges with file offsets, target instructions, raw sections,
reference bindings, placed hex and JSON comparisons.

## Reproduce

Repository root with work/ present, Python 3.12.3, Capstone 5.0.7,
GNU binutils 2.42, rustc 1.95.0. Standalone rustc probe.

~~~sh
d=research/work-items/RE-015-spot-mark-callers-115/duration-row-link
python3 -B "$d/verify.py" | cmp - "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo test --locked --offline --manifest-path src/node115-spot-mark-codec/Cargo.toml
~~~

## Implementation and comparison

Test results: two clean builds agree. Three raw equal and eight
placement-only matches across eleven full FDEs. 9688 bytes, 298 raw
differences, zero after 76 S-4-P fields using observed destinations,
no masks. Reject every individual byte flip, field mutation and
truncation. All 14 codec tests and make verify passed. At the base
make catalogue-check reported stale README.md.

## Results and limitations

Controller candidates for rust-alloc review include 0x3dcbe40 and
0x387e760. Preserve existing credit for 0x353a200 and shared helpers.
The 1489-byte drift definition still calls a separate merge and fails
the 2076-byte extent. Both incoming symbols are checked. Quicksort and
its helpers are compared separately within this build, with the drift
body excluded from the eleven. Do not combine builds as one graph.
Original flags, external implementations, unwind metadata and whole ELF
remain open. No gate requested. Next isolate merge import while keeping
DedupSortedIter out of line in bulk_push.
