# RE-009 #3910 storage | Error display on the directory failure edge

Base 070b6bb1552bdf0fa8c3a5356e8a51cba8030f95.
Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
All addresses are ELF VAs. This extends the adjacent home-error-cleanup
comparison without changing its Rust or dependency graph.

## Reproduce

From repository root use the same locked offline build and toolchain.

    p=research/work-items/RE-009-second-checkpoint-copy-115
    bash "$p/home-error-cleanup/replay.sh" >work/cleanup.log
    python3 -B "$p/home-error-display/compare.py" work/home3910build/release/home-error-cleanup >work/display.log
    diff "$p/home-error-display/results.log" work/display.log

## Evidence

Change types: non-ui

Proof of change: The wrapper supplies the home formatter and IO error
formatter together. Follow its second pointer at 0x1500bb5 via slot
0x64df4b0 to 0x5ca84b0..0x5ca8727. The original direct rustc comparison
had 519 bytes. The cleanup probe has 631 and its wrapper-selected
symbol now receives a complete comparison. The 23 emitted four-byte
fields are listed with source records and both decoded destinations.
The three libc imports agree by name and symbol version. The pad and
deallocation references reuse the earlier slots. Target-relative
bindings and inferred roles do not establish callee body identity.

Runtime logs: results.log includes the prior chain for context, then
full unmodified bodies and the relocation audit. The four signed
dispatch offsets relative to 0x948ca0 lead to identical body offsets.
The OS path uses the strerror import and the format record at 0x43d45c.
The panic path includes the same 18 literal bytes and relocated
84-byte rustc path at unix.rs line 178 column 13. For the simple kind
case compare 42 u64 lengths at 0x94a580 and relative i32 pointers based
at 0x94a6d0 with the source tables, then every pointed-to byte. The
42nd entry (index 41) is uncategorized error. The length table ends
where the displacement table starts. No claim for constructed invalid
enum values or indices beyond 41.

## Limits

No execution, errno-specific host output, allocator implementation,
dynamic custom-error display, vtable contents, or whole-storage identity
claimed. The separate callback at 0x5ca7380 and renderer at 0x150d950
remain to be compared. No gate change requested.

Test results: The two locked links in the preceding packet agree on
the wrapper and cleanup. For this additional comparison the retained
second link gives 559/631 direct bytes, 539/539 unmasked, 631 rejected
single-byte mutations including every displacement byte. Each message
also rejects a one-bit change at every byte. The display body is a
shared rust-std candidate for controller overlap review. Count it once,
separately from first-party storage. No new implementation dependency.
