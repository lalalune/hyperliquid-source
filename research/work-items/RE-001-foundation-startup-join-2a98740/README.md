# RE-001 #3906 · Startup future cleanup at 0x2a98740

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation allocation, rust-core dependency. Reference c1313ffac9 with
the [join capture](../RE-001-foundation-join-capture-2a9fba0/) on this lane.
ELF virtual addresses throughout. Static comparison only. No gate change.

## Evidence

Which destructors run when the startup join is abandoned? The poll at
0x2b41b70 calls the outer cleanup at 0x2b42726 and 0x2b43117. It also
calls the first child's cleanup directly at 0x2b41dec and 0x2b430c4.
The outer cleanup reads byte +31, skips values above 5 and dispatches
via six signed offsets from 0x6033ec. The checker follows each object
table relocation back to an instruction boundary in the same function.

| State | Destination | Operation |
| --- | --- | --- |
| 0 | 0x2a98766 | Release the two original shared owners at +8 and +16 |
| 1, 2 | 0x2a9887c | Return |
| 3 | 0x2a987a5 | Call 0x2a93ba0 on +48 |
| 4 | 0x2a9879a | Call 0x2ac2bf0 on +40 |
| 5 | 0x2a987c1 | Test nested state +976, then release the optional group at +48 |

State 5 calls the 848-byte capture destructor on +88 when the nested
state is zero. For nested state 3 the pointer at +968 supplies the
compare-exchange from 0xcc to 0x84. Failure calls through the table
at pointer +16, slot +32. The [spawn packet](../RE-001-foundation-join-spawn-2b3aba0/)
binds the call at 0x2b4261c to the table at 0x6449fb0. Its +32 entry
resolves to 0x2b18da0. The handle store at 0x2b42621 is at +1008
in the enclosing poll, consistent with the outer future at +40.
This is a conditional binding. The indirect instruction alone cannot
establish the live table. States 3 through 5 test remaining owner flags
at +25 and +26. The unwind path includes the pair drop at 0x2abaac0.

Both 176-byte children check three suspended tags at +0xf8a, +0xf80
and +0xf78 before dropping the nested wait at +0xf0. The subsequent
capacity at +0x98 is scaled by four and the box at +0x90 is released.
The same compiled child has two distinct target placements. The wait and
box edges distinguish them even though the unplaced text is identical.

| Child | Wait | Box | Error | Other caller of wait |
| --- | --- | --- | --- | --- |
| 0x2a93ba0 | 0x2aafb80 | 0x2ac3a80 | 0x2aaf620 | 0x2add291 |
| 0x2c826a0 | 0x2c95d40 | 0x2ca6e30 | 0x2c95a80 | 0x2cc3330 |

The wait functions read state +0x9a. State 3 drops a future at +0xa0.
State 4 checks +0x190 and +0x188 before the clock variant at +0x118
selects a shared owner release through 0x64dfdb8 or 0x64dfdc8.
The timer drop receives +0x128. The normal path in the 283-byte wait
calls the 213-byte NodeError drop. The 390-byte wait inlines the error
dispatch with the 0x70003 bit test and calls its 130-byte drop on unwind.
Both forms release an optional byte buffer at +0x28.

## Implementation and comparison

The independent Rust model uses actual async suspension and move
semantics. The setup binding lives across the first await. Retaining
a boolean through the last await and moving owners on different paths
reproduces the byte flags. The two builds of each variant use the same
[error layout](../RE-012-node115-gossip-error-ownership/error.rs),
[boxed state](../RE-002-node115-perpdex-owner-drop/probe/) and capture.
The second branch follows the [startup layout](../RE-008-node115-consensus-startup-future-drop-bytes/).
Only the addresses taken for ConsensusError, String and Option<String>
drop differ between the two positive configurations.

| FDE range, end exclusive | Bytes | Raw equal | Equal outside fields | Fields | LSDA |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x2a93ba0..0x2a93c50 | 176 | 152 | 148 | 7 | 32 |
| 0x2a98740..0x2a98941 | 513 | 441 | 437 | 19 | 76 |
| 0x2aafb80..0x2aafc9b | 283 | 243 | 239 | 11 | 44 |
| 0x2c826a0..0x2c82750 | 176 | 152 | 148 | 7 | 32 |
| 0x2c95d40..0x2c95ec6 | 390 | 346 | 342 | 12 | 44 |

Five disjoint target FDEs, 1,538 bytes, 1,334 raw equal and 1,314/1,314
equal outside 56 four-byte PC32, PLT32 or GOTPCREL fields with addend
-4. Zero whole bodies raw equal. The four distinct object bodies occupy
1,362 bytes in bodies.bin. Both child records use offset zero.
The checker compares all 228 exception-table bytes and CIE/FDE bytes
except the personality, CIE pointer, initial PC and LSDA fields.
It checks the personality slot, all five functions' destinations,
same-object helper sections, GOT resolutions and two jump tables.
Seven existing helper placements are replayed without credit. The box
comparisons reuse the prior source hash and leave their transitive
operands to that packet. The two NodeError helpers have text checks only.

Each single low-bit change, an alternative destination at every field,
a shifted window, truncation and extension fail. Changing bool to u8
changes 18 stable bytes in the outer function. Changing the vector to
u16 yields 174 bytes. Omitting only the Option<String> drop root gives
278 bytes instead of 283. See offline.log and census.json for raw
comparisons, masks, FDE locations, destinations, hashes and controls.

## Reproduce

Run from repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. Use fresh directories.
build.sh compiles two upstream rlibs and the final crate at opt-level 3,
checked overflow, 16 final codegen units and ThinLTO. The linker is a
no-op. No target or probe execution.

~~~sh
p=research/work-items/RE-001-foundation-startup-join-2a98740
bash "$p/build.sh" work/join-a
bash "$p/build.sh" work/join-b
python3 "$p/verify.py" work/join-{a,b} >work/join.log
cmp "$p/offline.log" work/join.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
~~~

Initial generation adds --write to verify.py and uses --register with
census.py followed by make catalogue.

## Limits

The names, Arc payloads, buffer type, transfer temporaries, atomic
ordering and original Rust source are inferred or stand-ins. The pending
poll implementations and opaque constructors model storage lifetimes only.
The Start, Wait and Timer leaf drops stand for calls with possible unwind.
Their bodies, the transitive call graph, data placement, runtime behavior,
other xrefs and full ELF identity remain open. Next compare the 0x2ac2050
cleanup reached from the startup branch and trace where it initializes
its nested setup state.
