# RE-001 · What does a 112-byte vector stride reveal about its elements?

Foundation #3906, rust-alloc. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference revision 48339de1eee13ce2dd46770cdd6cd688e84707ba.
All addresses below are ELF virtual addresses.

## Evidence

The complete 36-byte functions at 0x2300d00 and 0x242d220 each call
0x2327d60 then multiply nonzero capacity by 112 (48 6b f0 70 at +21).
The 273-byte callee walks that same stride. Its first three capacity
loads are at entry offsets 8, 32 and 56. Each nonzero value is shifted
left four before deallocation. At offset 88 the model instead needs
a vector of 24-byte records. Its length bounds a second loop that
releases byte buffers before freeing their containing allocation.

[Controls](offline.log) use the split destructor technique from the
[earlier probe](../RE-001-i3906-outcome-vector-release/probe.rs).
Replacing three [u64; 2] elements with u64 leaves both outer bodies
unchanged. The loop differs only at +108, +130 and +152, where the
three shift counts change from four to three. Using [u32; 4] instead
reproduces every non-field byte. This supports 16-byte elements.
The source types, padding contents and application owner remain open.
Next trace writes through each vector pointer to distinguish layouts.

[Records](records.json) preserve 326/345 raw matches and 325/325 outside
object relocation fields. Both parents have PLT32 at +5 to the same
compiled loop and GOTPCREL at +30. The loop has GOTPCREL at +47 to load
R13 for five call sites. All fields have width four and addend -4.
The three allocator references resolve to 0x64df4a0, then 0x635de30
through RELATIVE, consistent with _rjem_sdallocx. A one-bit mutation
at every byte separately fails comparison or destination validation.

## Reproduction

From repository root with the pinned artifact and FDE index, Capstone
5.0.7 and Rust 1.95.0 targeting x86_64-unknown-linux-gnu, run

    python3 research/work-items/RE-001-i3906-nested-stride-112/verify.py
    PYTHONPATH=tests python3 -m unittest test_nested_stride_112_115
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The verifier builds the manifest-pinned Rust probe and both controls
with ThinLTO, one codegen unit, O3 and overflow checks. Static comparison
only. The probe assumes non-unwinding drops and consumes storage without
resetting the input. Neither probe nor captured node is executed.
