# RE-009 #3923 · ABCI prefix removal through vector and tuple teardown

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base d5b0cb6e8f. ABCI caller, storage scanner and Rust library
drop glue. All results are static. No new registrations or gate request.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, libclang, rustc 1.95.0 (59807616e), LLVM 22.1.2 and the
[arc-link offline dependencies](../RE-009-i3923-abci-lthash-arc-link/README.md)
including the RocksDB 0.21.0 bindings-only build, use two fresh paths.

```sh
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2
p=research/work-items/RE-009-i3923-abci-slot-row-drop
for i in a b; do
    python3 -B "$p/rebuild.py" work/it23/$i-full
done
python3 -B "$p/check.py" work/it23/a-full work/it23/b-full >work/it23/replay
cmp "$p/offline.log" work/it23/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial capture used `--write` on check.py. [result.json](result.json)
retains the build argv, generated input digests, object bytes, linked
and native bytes, relocation fields, calls and unwind records.
[offline.log](offline.log) lists the complete selected extents and counts.
The final crate uses ThinLTO, five codegen units, opt-level 3, overflow
checks and cold call-site threshold 60. External references may remain
unresolved. No executable is run.

## Evidence

All addresses are ELF VAs with exclusive FDE ends. The prefix removal
at 0x3c27d10 calls the scanner at 0x3c27d33. The scanner reaches the
decoder at 0x3d4a436. The decoder stores tag four at 0x3d482cd and the
scanner sets eax to three at 0x3d4a521. The probe models these as owned
decode bytes and a status string. Original variant names remain unknown.

The caller's cleanup at 0x3c27f0f goes to 0x3cfb490. The scanner calls
0x3d55e60 at 0x3d4a5dd and 0x3d4a603. Both 94-byte wrappers enter
0x3da4c20 and free nonempty allocations at capacity times 96 on both
normal and unwind exits. One linked function at 0x28190 serves both.
The loop ends at 0x3da4cc4. Empty length exits at +0x63. Each iteration
advances 96 bytes. The outer word at row+56 gates inspection of row+64.
Inner tags below two skip release, two calls through the first slot of
the runtime table, and the buffer path skips zero capacity.

[check.py](check.py) decodes the loop LSDA. The indirect call at +0x29
lands at +0x6f on unwind. The countdown skips the faulting element and
calls 0x3d87230 at 0x3da4cac for each remaining tuple. The range
[+0x85,+0x91) has action one and pad +0x9e, which calls panic_in_cleanup.
The tuple ends at 0x3d87268. Its +0x16 compare against three has no
consuming branch before the capacity test overwrites flags.

## Implementation and comparison

The [previous vector packet](../RE-009-i3910-slot-vector-release/)
needed separate one-buffer and two-buffer builds. The latter had 40
non-relocation differences in the loop. The earlier [joined scan](../RE-009-i3923-abci-lthash-arc-link/rows.json)
emitted 206 bytes there. [rows.rs](rows.rs) retains both buffers and
uses an ordinary tuple of SlotKey and Result with automatic destruction.
[rebuild.py](rebuild.py) reuses the [slot batch](../RE-009-i3923-abci-slot-batch/)
and scan sources, removes the manual error holder and exposes a separate
error release in the row crate. This is one compiler context that yields
the observed glue. The native source organization is unresolved.

Both builds agree. Nine of ten selected target FDEs qualify outside RELA
fields, zero raw-equal, eight distinct qualifying linked functions. For
the two wrappers, loop, tuple and 0x3d57b50 error release the checker
applies S+A-P to disjoint four-byte PLT32 or GOTPCREL fields with addend
-4. It verifies both linked calls, GOT resolutions and resume stubs where
applicable. Counting the wrapper once gives 323/362 raw, 322/322 outside
fields and 362/362 after placement. A shifted start, truncation, shifted
destination and one changed bit per placed byte fail. Context functions
retain selected call bindings only. CIE, CFI and LSDA checks cover all
qualifying functions, resolving personality pointers and allowing trailing
CFI nop padding.

The batch at 0x3d4c440 falls to 585 versus 601 bytes. Its earlier match
used the manual holder and three codegen units. The full unequal bodies
are retained separately. Next reconcile the consuming iterator release
at 0x3d56240 with this tuple model. Dynamic dispatch targets, allocator
identity, remaining dependencies, whole-ELF layout and the ABCI denominator
remain open.

## Joined batch and consuming iterator

The second model, built against the same #115 digest above, closes the
585/601 discrepancy while keeping the scanner, decoder and full vector
destruction. It adds the consuming iterator to the same build. Replay
from the same environment with four additional fresh directories.

```sh
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2
p=research/work-items/RE-009-i3923-abci-slot-row-drop
for i in c d; do
    python3 -B "$p/combine.py" work/it23/$i-full --five
done
for i in e f; do
    python3 -B "$p/combine.py" work/it23/$i-full
done
python3 -B "$p/check.py" work/it23/e-full work/it23/f-full --combined work/it23/c-full work/it23/d-full >work/it23/joined
cmp "$p/combined.log" work/it23/joined
```

[combine.py](combine.py) changes the final crate from five to seven
codegen units and keeps the other flags and dependencies above.
[entry.rs](entry.rs) defines the 96-byte row with an explicit 64-bit
tag at +56, followed by an active value or error at +64. The decoder
maps the borrowed input result through a generic conversion. After
prefix subtraction the caller relinquishes the vector to the batch.
[consume.rs](consume.rs) moves ownership of the allocation to the
iterator with an explicit error destructor. Both row types have C
layout with the same field offsets. The consuming view uses a transparent
wrapper over the same error. Compile-time checks cover size, alignment and tag offset.
The wrapper models how release is factored. The original type declarations
and source-level ownership transition remain inferred.

The [two-build comparison](combined.json) follows 21 calls across
15 target FDEs. All fifteen qualify outside relocation fields and none are
raw-equal. The batch calls the 288-byte iterator release at 0x3d4c5f3
and 0x3d4c67d. The iterator's exceptional loop checks the tag at
0x3d56349 and releases the error at 0x3d56353. That call and the
scanner call at 0x3d4a5b6 reach one native 48-byte function at
0x3d57b50. The probe reaches two definitions at 0x292b0 and 0x30930.
Their unplaced bytes and resolved allocator agree. The two native
vector wrappers still share one probe definition at 0x283c0.
Likewise the pair cleanup at 0x3d54580 has two probe implementations,
0x2b690 from the slot key and 0x2b6c0 from the batch. Both have equal
object bytes and resolve the same two allocator references.

The 365-byte DB write at 0x3d5eba0 also qualifies in this build.
The two five-unit controls produce 368 bytes versus 365. Only the final
codegen unit count changes. The full unequal write is retained in
combined.json. In the seven-unit build the call from 0x3d4c613 resolves in both images. The write panic
references the same 38-byte literal at native 0x94440f. The Location
at 0x64c0f18 gives db_options.rs line 3195 column 9. Path prefixes
differ between the vendored and public RocksDB sources. The checker
binds GOT entries using the earlier joined packet and the probe's
dynamic relocations. Native C library implementations remain open.

Counting each shared body once gives 14 comparisons, 4,130/4,628 raw
bytes equal, 4,092/4,092 outside 134 RELA fields and 4,628/4,628 after
placement. [combined.log](combined.log) includes both pairs of error and
array comparisons for review. Each placed body passes the same corruption
controls. For the caller, scanner, decoder and concat the checker uses
the earlier arc-link rows.json as a second source of destination labels.
It resolves linked symbol starts, imports, the two jump tables, decoder
literals and source locations. The growth specialization uses a different
Rust hash. Its slot 0x64e9690 points to 0x43bbdb0 in the native image.

Placement assumes the witnessed external role bindings. Of 11 external
direct or address-taken function references recorded with both lengths,
two have unequal callees. Scanner +0x409 calls a 58-byte ReadOptions
release versus 93 at 0x46eccb0. Decoder +0x51 reaches 2,125 bytes versus
2,066 at 0x3151e90. Equal lengths on the other nine do not prove their
bodies. The full call graph, dynamic vtable, absolute layout and native
sharing remain open. No new window or gate credit. Next test whether
the scanner retains the 93-byte options cleanup when the DB write and
iterator are both present.
