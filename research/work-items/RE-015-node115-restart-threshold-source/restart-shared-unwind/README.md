# RE-012 #3927 · Restart task last-owner unwind

Node-runtime, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8f07a2edf61e41910140da4a4e2edd59b68d27be.

## Reproduce

From the repository root run
`bash research/work-items/RE-015-node115-restart-threshold-source/restart-shared-unwind/replay.sh`
with Python assertions enabled. [Offline log](offline.log) records compiler
and tool versions, hashes, disassembly, raw bodies, relocations and controls.
The standalone src/node115-restart-delay/comparison/owners.rs emits Rust
standard library drop glue using the comparison allocator in task.rs.
No linking or captured execution. The enclosing crate separately passed
25 tests with `cargo test --offline --locked --release --manifest-path src/node115-restart-delay/Cargo.toml`.

## Evidence

Previously [task teardown](../restart-task-destruction/README.md) modeled
last release with an external hook. ELF VAs 0x2aaf71a, 0x2aaf759 and
0x2aaf797 all reference 0x64dfdc0, relocated to 0x5ce8580. The helper
reads allocation and metadata pointers. A non-null destructor is called
at 0x5ce85a8. The LSDA at 0x40345c covers offset 40 length 2 and
lands at offset 130. This sends the same two pointers to 0x5ce7e00
at 0x5ce860b before resuming unwind. Normal and exceptional cleanup
skip the all-ones allocation sentinel and decrement the weak count at
+8 otherwise. Last weak release uses size and alignment from metadata
+8 and +16 and tails through 0x64df4a0, relocated to 0x635de30.

## Implementation and comparison

The independently instantiated Arc dynamic payload reproduces the
borrowed allocator weak drop. The owned Global weak alternative is
90 bytes against 80 and excluded in full. The Arc object relocation
itself names the borrowed variant. Two optimized checked ThinLTO builds
agree. FDE offsets 0x72c1c8 and 0x33f590 use .eh_frame VA 0xca6ed8.
Text file offsets equal VA less 4096.

| Half-open VA | Raw equal | Four-byte relocation offsets |
| --- | --- | --- |
| 0x5ce8580..0x5ce8618 | 142/152 | 120, 140, 148 |
| 0x5ce7e00..0x5ce7e50 | 77/80 | 75 |

Zero differences outside four compiler PLT32/GOTPCREL fields. Each
destination checked separately. All 16 Arc LSDA bytes including padding
match. Rejected flips at each entry and each displacement (six controls).

## Limits

This identifies shared code used on the restart path. The catalogue
already counts these under evm and foundation as dependencies. No new
window registration or gate. The payload trait, concrete vtable, allocator
body, complete CFI and linked identity remain unverified. Next trace the
task constructor stores supplying metadata at +40 and +136.
