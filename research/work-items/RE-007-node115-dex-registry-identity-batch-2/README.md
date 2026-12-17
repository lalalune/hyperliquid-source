# RE-007 #3920 · HIP-3 field emission and selector ordering

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f5b3959b19170f1623ad8758a27db177d17b4117`. This partial batch asks
whether the three outlined field writers and the selector ordering used by
`src/dex-registry` agree with the captured code.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) covers the regression before and after the change, two independent Rust builds, field boundary tests and crate tests on Linux x86-64.
- Proof of change: [Full comparisons](records.json) cover eight previously absent FDEs. At ELF VA `0x35bf6cd..0x35bf6e4` B-tree search subtracts eight for unit tags and selects rank 15 for tags below eight. At `0x35bf750` it compares the inner tags. Deque search repeats this at `0x4552da8..0x4552df6`. Both helpers are already raw-equal in RE-001-i3920-hip3-check-and-subdeployers. The integrated BTreeMap now writes tags 8 through 22 followed by 0 through 7. Tag decoding and single-action names are unchanged.
- Runtime logs: [Static comparison and reconstructed Rust only](offline.log). No node execution.

From the repository root run

```sh
make fde-index
python3 -B research/work-items/RE-007-node115-dex-registry-identity-batch-2/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/dex-registry/Cargo.toml
objdump -d -Mintel --start-address=0x35bf6c0 --stop-address=0x35bf830 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4552d70 --stop-address=0x4553089 artifacts/node/115/hl-node
```

The verifier includes the exact Cargo and rustc options and uses the existing
#3920 ELF reader. It checks full .text FDE bounds against the regenerated
.eh_frame index. The field boundaries and helper roles follow the
dex-registry-hip3-subrecord-helpers-115 packet. The 197-byte functions
at 0x2ce6f90, 0x44f8ed0 and 0x56746c0 compare byte +27 with one,
optionally write fixstr 13 and tail-call the sequence wrapper.
The 252-byte functions at 0x2cea920 and 0x44fbf10 test for nonzero,
optionally write fixstr 26 and convert the integer writer's result.
The third cap helper at 0x5676b40 is already covered separately.

The first five functions contribute 1,095 bytes from rustc objects. Of those, 1,022
agree before normalization. All 1,019 bytes outside 19 ELF relocations
agree. Zero raw-equal functions, five relocation-qualified, zero unmatched
within these five. Only the four-byte PLT32 and PC32 fields in records.json
are masked. Their decoded target VAs are independently checked against the
sequence, integer, reserve and literal references. The verifier rejects
an end shift, opcode flip and displacement flip for each function.

The field bodies specialize HIP-3 keys. Original Rust symbol names and
whether a serializer macro or generic generated the bodies remain inferred.
The harness models the output slot and error storage. It uses the crate's
value encoders and keeps the integer result opaque to optimization. The
callees, marker payload, failure behavior, linker placement and whole ELF
are outside these comparisons. This adds no gate. The third field uses the
nine-word iterator handoff at 0x2ce96a0.

## Asset caps follow-up

Initial comparison based on 4c8a69f8e plus the earlier #3920 batches. The new [projection](caps.rs) covers 0x2ce96a0,
0x44f7950 and 0x5676d60. The same verification command above checks all
eight bodies. Reproduce the downstream controls with

```sh
python3 -B -m unittest tests.test_dex_registry_stage_writers_115 tests.test_dex_registry_container_writers_115 tests.test_hip3_subrecord_helpers_115 tests.test_dex_registry_closure_115
objdump -d -Mintel --start-address=0x2ce96a0 --stop-address=0x2ce983f artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2202220 --stop-address=0x22024e7 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x22877f0 --stop-address=0x22878d9 artifacts/node/115/hl-node
```

At 0x2ce9709 the container niche selects a tree or a deque. The deque
path at 0x2ce9730 computes two 16-byte-stride ranges including wraparound.
The stores at 0x2ce9787 assemble nine words. The call at 0x2ce97bd
passes the iterator to 0x2202220. The destination computes the count
from the two ranges or the last word. At 0x22022b7 it calls the array
header writer 0x25e7c10. The entry writer 0x22877f0 emits 0x92 at
0x228782b or defers the pair header to the first stage for flag 2.
The [stage interpretation](../dex-registry-stage-writers-115/README.md)
checks unsigned key and value encoding including the deferred path.

Previously the integrated schema emitted 0x80 for an empty cap table.
The pre-rebase test failed there on the old encoder. Commit 48a8f7ddd
independently fixed the schema and supplied equivalent regression tests.
The merged projection uses that encoder with a full-width iterator and
retains the upstream tests. The offline log separates the two builds.
The harness checks a split deque and a tree with the same entries,
including a key above u32::MAX. The generic writer accepts two u64
words. The concurrent RE-007-node115-oi-state-emulation change also
uses full-width keys in Hip3Schema.
The admitted asset domain and behavior above u32::MAX entries remain open.

A direct match expression produced 430 bytes. A single-use Option slot
in the projection produces the shared stores. This is a compilation
choice, with no inference about the original source spelling. Each new
415-byte body matches outside PLT32 offsets 286, 332 and 389. The first
call selects the respective container writer, the other two select
reserve. Raw agreement is 403, 403 and 405 bytes respectively. Across
all eight bodies 2,233/2,340 bytes agree raw and 2,228/2,228 outside
relocations. All eight are qualified, zero raw-equal and zero unmatched.
The three new tests of each body corrupt an extent, an opcode or a
destination. The status slot, error paths in callees, direct helper
identity and final placement remain open. Next compare the buffered
address stage at 0x2299050. Identity stays false.

## Registry check

The first-party census test pinned 5,337 windows and an explicit set
of non-census IDs. Registering these three batches failed that check
with 5,348 windows on 4fee6152f. The test now independently pins all
11 compared addresses, complete extents and raw byte counts. The offline
log records the failure and the successful rerun on that base.

After fa77e0fd3 changed the upstream census to allow new windows,
only the eleven DEX assertions are needed here. Two retain the scan IDs
from c2990f4fa, leaving nine new registrations. Counts in the offline
log describe the corresponding earlier snapshots.

During integration, the adversarial Main fixture from 09c3eac6f
failed to compile against all four typed open-interest fields. The
fixture now supplies typed empty collections and a zeroed bucket guard.
The four adversarial cases and the wire-format integration tests pass.

## #3920 follow-up on 565fc882f

[Stage source](stage.rs) and [offline log](stages.log) extend the comparison
to the sub-deployer pair and its address field. Run the same verify.py and
component test commands above. The verifier builds a separate locked Cargo
probe twice with rustc 1.95.0, ThinLTO, overflow checks, PIE and 16 codegen
units. The allocator is tikv-jemallocator 0.6.0. Only compiler object output
enters bodies.bin. No captured program runs.

| ELF VA of tuple stage | ELF VA of pair | Raw agreement, tuple | Raw agreement, pair |
| --- | --- | --- | --- |
| 0x2299050 | 0x22927f0 | 273/287 | 428/453 |
| 0x41d3d00 | 0x41c2c30 | 271/287 | 425/453 |
| 0x53207f0 | 0x5312380 | 273/287 | 427/453 |

The [prior stage traces](../dex-registry-stage-writers-115/stage-roles.tsv)
supply the call relationships. In copy one, 0x2292810 selects the deferred
header for mode 2. At 0x229284e the array writer receives 2. Other modes
store 0x92 at 0x2292880. After the variant call at 0x22928b6 the pair
passes its stage and address set to 0x2299050. At 0x229906a an absent
buffer skips directly to the streaming path. A pending buffer emits the
u32 hint at +32 followed by unsigned byte values. At 0x2299102 a nonempty
allocation goes to slot 0x64df4a0. The capacity changes to the absent
sentinel at 0x2299112 before the tail jump to 0x2228ba0. Both earlier
error exits bypass this change. Check with

```sh
objdump -d -Mintel --start-address=0x22927f0 --stop-address=0x22929b5 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2299050 --stop-address=0x229916f artifacts/node/115/hl-node
```

The crate now supports the pending address field as well as direct
streaming. Tests distinguish the hint from byte count, unsigned 127/128
and empty from absent. The projection injects failures at the header,
second byte and address set, and checks all 23 actions across four modes.
Its successful path uses the crate's action and address codecs. The
fallible return layout, internal names and concrete writer type are
inferences. The end call models streaming success only. Pending end
behavior, allocator and unwind implementations, fault behavior of the
actual callees and final link placement remain outside these windows.

Earlier local variants gave 275 bytes with a call instead of the tail
jump and 450 bytes with an in-memory increment. The final source uses
a marker payload behind the writer boundary and a single-element array
extend. Across six new FDEs 2,097/2,220 bytes agree raw and 2,076/2,076
agree excluding only the 36 four-byte PLT32 and GOTPCREL relocations
in records.json. All six are relocation-qualified, zero raw-equal,
zero unmatched. The verifier checks each displacement against its
specified destination, then mutates every displacement independently
as well as each extent and initial opcode. Across fourteen FDEs that
gives 92 rejected controls. Identity remains open.

## #3920 membership follow-up on 0ef4c7c8e, replayed on 0cc8610e3

[PermissionTable](../../../src/dex-registry/src/permissions.rs) checks
explicit grants in a sorted deque or tree. The [build](member.rs)
instantiates that code with the nested selector from the
[earlier lookup packet](../RE-001-i3920-hip3-check-and-subdeployers/).
The top-level deployer bypass remains in SubDeployers::is_authorized.
Reproduce with the packet verifier and component test commands above.
[Offline log](membership.log) includes the comparison without the
member-specific LLVM option.

At 0x469e18e, negating the first word tests for the high-bit-only
tree sentinel. The tree root and height go to 0x35bf6c0. In the deque
branch, 0x469e1ee rejects a search miss and 0x469e1f6 independently
checks the returned index against length. At 0x469e200 the head offset
is added and the physical index wraps by capacity. Entries are 32 bytes
with a 24-byte set at +8. The address search at 0x469e260 compares
20 bytes per key and branches into children at +0xe8. These offsets
support the ordered collection choice. The crate tests exercise a
split ring, all 23 selectors, a missing selector, empty sets, deeper
trees and addresses differing only in the final byte.

The default branch folding produced a 370-byte caller. Treating the
post-search bounds miss as cold and using rustc 1.95.0 with
`-C llvm-args=-simplifycfg-branch-fold-threshold=1` for member.rs
produces the complete 354-byte caller. The option is a reproduction
choice. The original profile and source spelling remain unknown.

At 0x469e170..0x469e2d2, 342/354 bytes agree raw and 342/342 outside
the four-byte PLT32 fields at +63 and +122 and GOTPCREL at +194.
The verifier checks both compiler relocation symbols against the
same build's raw-equal 368-byte and 793-byte helpers and the third
against the memcmp import in slot 0x64dfb50. Only the 354-byte caller
is newly registered. The helper IDs are retained without duplicate
credit. Across the 17 comparisons two are raw-equal, 15 qualified
only and zero unmatched, with 101 rejected corruptions. The integrated
grant table still uses a tree. Map construction, native threshold,
ELF placement and caller closure remain open. No gate change.
