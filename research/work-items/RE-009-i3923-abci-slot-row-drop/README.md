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
