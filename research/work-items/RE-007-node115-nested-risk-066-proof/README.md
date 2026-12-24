# RE-007 #3916 · Rank caller placement at the maintenance row boundary

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. MIT offline
analysis. Only this packet adds files. The verifier predicts the existing
rank comparison's outstanding address fields and checks the call path.
The log records compiler text, ELF relocation inputs, disjoint references,
raw differences and controls. The manifest pins all three files.

## Scope and observations

The child manifest in src/node115-margin-flat-compose/row-adapter points
at src/node115-margin-row/lib.rs. Its first_selected_row is a point model
at 0x38b5592. The dependency-free adapter supplies a build path. There is
no claim that this crate graph shipped. The separate MIT rank harness
in [position-rank](../RE-007-node115-position-rank/) uses stand-ins for
tiers and maintenance. Its previous comparison checks linked destinations
against a table. The new question is whether references **outside rank**
can predict every relocation field of that compiled caller.

The seed catalogue is empty. The origin/main catalogue inspected at
35e1f98ed210f6f29a098700b47c42a10d8479a0 and the prior rank record
identify node115-risk-position-rank-446b840. The actual .eh_frame extent
0x446b840..0x446bc30 agrees with work/index/node-115-fde.tsv.
Of 1,008 compiler bytes, 910 agree raw. All 908 outside RELA agree.
Two bytes within RELA already agree by coincidence. All 100 field bytes
are predicted, explaining 98 differences without modifying either input.
Coordinator candidate for supplemental placement evidence on this existing
row only. Zero new windows, memberships or gates.

The entry CFG reaches 0x446ba32. R12 addresses the stack object at
rsp+0x40. The tiers call and subsequent maintenance call reuse it in RDI.
RSI receives R14 at 0x446ba3b. The next test reads R15B, leaving the
maintenance result unused at that test. Disjoint position summary calls
0x448b89e and 0x448b8aa supply the two GOT addresses. RELATIVE records
resolve them to 0x3c43150 and 0x38b54b0. The latter FDE reaches its
range call to 0x3cd80d0, the byte load at 0x38b5592 and both division
widths. Reachability follows direct branches with calls assumed to return.
It establishes a structural path, without asserting feasible inputs.

## Method and inference

Reuse the prior packet's offline ThinLTO build and object reader, including
its symbol/FDE extent checks. No linked operand table feeds predictions.
The five disjoint FDEs in offline.log provide two search targets, seven
GOT slots, four Locations, a message and a vtable. In particular the
Result failure block at 0x4473275 supplies the message, vtable and
entry Location together. Check path, line and column through dynamic
relocations, the vtable header and a method FDE. Three numeric constants
each have one exact .rodata occurrence. Resolve PLT32 (4) by direct
destination, GOTPCREL (9) by slot and PC32 (2) by data address. Compare
each signed little-endian S + A - P prediction directly with its field.
The log ends each RELA line with the object symbol (trailing Rust 17h hash omitted for display only) or data starting
at that symbol, which can include trailing pooled bytes.

Role assignments use known peers and source context. They are informed
by prior research, not blind discovery. The harness Locations use local
coordinates mapped by role. Agreement does not establish original linker
rules, pointed-to data identity, helper implementations, unwind equivalence,
risk units or the complete liquidation policy. No captured code executed.

## Evidence

Change types include non-UI research only. [Offline log](offline.log)
contains the proof and test results. Each of 25 independently corrupted
input fields and a corrupt entry opcode must fail at the named check.
Use Linux x86-64 rustc +1.95.0 with vendored inputs. The verifier sets
two Cargo jobs and builds in ignored work/066build using the rank
harness with --release --locked --offline and -C save-temps.

```sh
P=research/work-items/RE-007-node115-nested-risk-066-proof
python3 -B "$P/replay.py" >work/066check && cmp "$P/offline.log" work/066check
(cd "$P" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

make doctor passed. Before packet edits, make verify passed pinned binary
and import checks then stopped in verify_packets.py with
`Packet file digest mismatch: tools/blob_file_report_115.py`.
Boat reported an aborted upstream update with 396 unrelated status entries.
Those changes remain outside this commit. The failure applies to this
checkout and has not been attributed to clean main. No suite or CI claim.

The initial two-job offline release build completed in 36.81 seconds.
A separate temporary-directory rebuild attempt exited 137 with no output.
The initial replay used the successful work/066build Cargo directory.

After Boat requested a rebase, a clean two-job build and packet replay
passed in an isolated partial checkout of upstream base
`35e1f98ed210f6f29a098700b47c42a10d8479a0`. Only Rust hash suffixes
in four search symbol labels differed between builds. Omitting terminal
17h plus 16 hex digits and E in the display produces identical logs.
No code bytes or RELA values are normalized.
