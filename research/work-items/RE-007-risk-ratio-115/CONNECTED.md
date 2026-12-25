# Collector with recorder, map insertion and allocator linked

After [run.sh](run.sh), run `bash research/work-items/RE-007-risk-ratio-115/connected.sh`
at repository root on Ubuntu 24.04 with GCC 13.3.0-6ubuntu2~24.04.1.
[connected.log](connected.log) records the result. No additional window
credit is proposed. The only candidate remains the collector.

[connected.sh](connected.sh) copies the unchanged collector to the build
directory and switches subtraction from a counting test sink to the
[reconstructed recorder](../../../src/node115-overflow-event/src/overflow_event.rs).
[events.rs](events.rs) supplies its map with the existing
[L1Map insertion](../RE-001-node115-foundation-l1map-insert-inlined/src/l1_map/mod.rs)
and adapts construction and lookup. The initial AdaptiveMap alternative
gave a 1,187-byte insert. L1Map gives the full 1,177-byte target body.
Both use the locked, vendored dependencies of the
[recorder probe](../RE-001-node115-overflow-event-identity/probe/Cargo.toml).

The seven tests check the same rows, panic precedence and balances with
the new recorder. An overflow records the subtraction source at line 16
for kind 0. The no-overflow case leaves no such entry. The original
counter build separately verifies call multiplicity. These runs demonstrate
returning behavior on synthetic inputs. Contention, unwind behavior of
the underlying lock and target execution remain untested.

[connected.py](connected.py) traces both new executables from the gather
call through the collector and first-row closure to the same 369-byte
recorder and its insert. All ten Rust FDEs give 4,423 code bytes with
94 checked four-byte relocation fields. Unwind rows agree modulo trailing
CFA nops. The recorder and insert also match the registered unlinked
digests and operand destinations. The licensed recorder emits a dead-code
warning for its unused `record_at` helper.

The allocator enables `profiling` and `stats`. On this host automatic
detection gave LG_VADDR 57. That build matched malloc, sdallocx and
rallocx, but realloc was 7,987 bytes vs 7,975 and mallocx used a different
radix-tree leaf layout at the same extent. Setting the supported
`JEMALLOC_SYS_WITH_LG_VADDR=48` reproduces all five
[registered allocator](../RE-002-node115-jemalloc-source-link/README.md)
object hashes and 397 relocation records. All 18,939 linked positions
outside the four-byte fields agree over 20,527 bytes, including linker
relaxations. The checker validates the registered node displacements
and TLS offsets against the ELF. Transitive allocator referents rely on
the prior placement proof. This comparison establishes neither new
native coverage nor whole-binary identity.
