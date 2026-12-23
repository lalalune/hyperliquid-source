# RE-002 #3929 · Which secp256k1-sys exception tables survive in #115?

Component `vendored-crates`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Static non-UI proof.
This packet adds the offline verifier, its log, this analysis and a manifest.
No registry or gate change.

## New evidence

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[build provenance](../RE-002-build-provenance/provenance-115.json) leave
`z_vendor/secp256k1-sys/src/lib.rs` unversioned. The separate suffixed
directory identifies 0.10.0. The [native replay](../RE-002-node115-secp-c-link/README.md)
already places both C blocks and the [callback replay](../RE-002-node115-secp-rust-callbacks/README.md)
covers both Rust pairs. The question here concerns the second pair's
exception metadata and two adjacent tables without FDE references.

| ELF VA | Compiled source association | Raw result |
| --- | --- | --- |
| 0x3fdc58 | context_create | 16/16, no FDE points here |
| 0x3fdc68 | context_destroy | 16/16, no FDE points here, system allocator control 14/16 |
| 0x3fdc78 | default_error_callback_fn | 16/16, referenced from 0x13ca700 |
| 0x3fdc88 | default_illegal_callback_fn | 16/16, referenced from 0x13ca718 |
| 0x13ca700 and 0x13ca718 | two contiguous callback FDEs | 26/48 before placement, 48/48 after |

Candidate for coordinator review is the 64-byte exception block
`[0x3fdc58,0x3fdc98)` and its 48 bytes of callback FDEs. The first
32 bytes have weaker ownership evidence. The shared CIE and previously
registered executable bodies receive no new credit.

The four 16-byte language-specific data areas (LSDAs) in object section
order occur together twice in the target exception section. The earlier
hit is 0x3fdc18. To choose independently, take the registered serde drop
at 0x5c4e620 from [JSON content](../RE-002-node115-json-content-link/README.md).
Its FDE at 0x13ca730 uses LSDA 0x3fdc98. Subtract the compiled table
sizes and the two retained FDE sizes from these peer boundaries. This
assumes contiguous records in each stream. Check the prediction against
the actual ELF, including every parsed FDE's LSDA pointer into the block.

The [prior context assignment](../RE-002-node115-secp-rust-callbacks/README.md)
at 0x64da3a0 gives error and illegal entries from RELATIVE addends at
+0xb8 and +0xa8. Replay the published Rust code with the target vendor path
remap and check both full bodies (194/240 unlinked, 240/240 placed),
their Display helper and panic bindings using the prior verifier's routines.
Both Cargo callback sections also agree with the remapped unlinked text.
The source locations discriminate the two copies. No callback operand
or measured FDE field determines placement.

Use the object's PC32 relocations with zero addends for code and LSDA,
computing S-P. Recompute each backward CIE distance from field VA to the
peer's CIE. The shared zPLR CIE at 0x103d604 agrees over 32 bytes including
the indirect personality field. Its slot comes from the unique RELATIVE
addend for [rust_eh_personality](../RE-002-node115-std-vtable-link/linked-comparison.json)
at 0x5cad7b0, whose 1,439-byte body hash is rechecked. All comparisons
are unmasked. [Offline output](offline.log) includes object hex, relocation
tuples (offset, ELF type, addend, symbol), raw differences and destinations.

For both callbacks the single call-site row covers [+0x44,+0x70).
The calls at +0x57 and +0x6a resolve through the GOT to panic_fmt and
panic_const_add_overflow. Action 1 has signed filter -1 and next 0.
The landing pad at +0x72 calls panic_cannot_unwind outside the protected
range. Capstone checks branch boundaries and the three indirect calls.
Moving each real LSDA's landing pad one byte into the call is rejected
by the instruction-boundary check independently of target hashing.

## Allocator differential and limits

Build the existing locked [harness](../RE-002-node115-secp256k1-error-display/harness)
twice, deleting only the two-line global allocator declaration in the
temporary control. The jemalloc object's destroy tail transfer references
`_rjem_sdallocx` with GOTPCREL at +0x3b. The control references `free` at
+0x2c. The protected region starts after that transfer. Its length stays
0x25 while start and landing pad change from 0x3f/0x66 to 0x30/0x57.
These are exactly block differences 21 and 23. The control block has
zero aligned hits. A separate standalone ThinLTO probe also produced
0x30/0x57. The verifier retains the controlled Cargo comparison.

This supports jemalloc-compatible code generation and retention of tables
for discarded wrappers. Neither context wrapper has a corresponding FDE
reference into this block. Their live code, allocator calls in the node,
historical dependency graph, exact release, private edits elsewhere and
unique build flags remain unproven. No evidence here requires a fork.
The next question is whether another public release reproduces the same
four tables and source coordinates. No target execution or runtime claim.

## Offline replay

From the repository root with the existing Cargo cache and Linux AMD64
toolchain. Tested with Python 3.12.3, pyelftools 0.32, Capstone 5.0.7,
rustc 1.95.0 (59807616e), GNU ar and Cargo +1.95.0. The harness lock SHA-256
is `16f076e35c79bcd2664cf0d1bfacc82e5e7c61dbed90b9f947a1b0a3e6c24a73`.
The public CC0 secp256k1-sys 0.11.0 archive SHA-256 is
`dcb913707158fadaf0d8702c2db0e857de66eb003ccfdda5924b5f5ac98efb38`,
VCS `7758313433794fe50c522b4cfc84f72e9f67c60b`. Cargo uses
`+1.95.0 rustc --quiet --locked --offline --release -j2 --target-dir <temp> -- -Csave-temps`
with the harness's ThinLTO, opt-level 3 and overflow checks. Standalone
rustc flags and path remap come from the callback packet's build_rust.
Scratch builds stay under work/. Only build tools and static readers run.

```sh
make doctor
make verify
p=research/work-items/RE-002-node115-dep-vendored-crates-secp256k1-sys-proof
python3 -B "$p/verify.py" > work/secp115-replay.log
cmp "$p/offline.log" work/secp115-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
