# RE-009 #3910 checkpoint listing error destruction

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7e6f972e5e68d29c49b9c362624ea0f285371f67. Linked ELF VAs.

## Evidence

Change types: non-ui

Proof of change: At 0x4468eae the vector selector calls through 0x64e0968.
The wrapper at 0x1501290 maps opener tag 2 to tag 1 via 0x14cc980.
At 0x4468ec4 the selector forwards the +8 payload and sets the high-bit
sentinel at 0x4468f2e. The constructor at 0x14cc070 installs table
0x63fa3a8 and stores the I/O error at +56 in a 64-byte allocation.
See RE-012-node115-startup-directory-admission for the opener and
RE-001-node115-foundation-modified-time for the conversion. This check
follows the first table slot to their unresolved destructor.

## Reproduce

Test results: From repo root run
`bash research/work-items/RE-009-node115-checkpoint-scan-errors/listing-error-drop/replay.sh`.
Two clean offline dependency builds with ../diagnostic-construct/Cargo.lock
and ../Cargo.toml, then Rust 1.95.0 ThinLTO with two codegen units.
The compiler probe uses anyhow 1.0.86 and tikv-jemallocator 0.6.0.
Only static comparisons run. The final Python check can also run separately
with the two build directories as arguments.

Runtime logs: offline.log records the comparison and control results.
Use sha256sum -c MANIFEST.sha256 in this directory.

## Implementation and comparison

The independent listing.rs probe also exposes a borrowed dyn Error.
In this build the compiler passes the address at +56 on both ordinary
and cleanup paths. The prior compiler output loaded its contents.
The probe is a codegen context, not evidence of the original Rust spelling.
The previous negative is replayed from the foundation records unchanged.

## Results and limitations

Controller candidate 0x14cb850..0x14cb8b5, vendored-crates anyhow object_drop.
One complete FUNC/FDE, 74/101 raw bytes, 71 to 73/73 outside seven
four-byte RELA fields. All destinations checked including two calls
to 0x14c4d00. One bit flip at every byte rejected by comparison or
destination check. No linked equality, runtime, transitive helper or
gate claim. Next compare the borrowed and boxed Error methods.
