# RE-001 #3906: complete grace-predicate boundary reconstruction

Component: foundation. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Authored on `2b09d6804100acdfaaccef7d079fb63244145def`; initial latest-main
inspection `42a0081a4`; final precommit fetch inspected `5314014a3`. No captured execution or instruction emulation.

## Distinct result

The earlier worker packets [lazy-clock](../RE-001-i3906-foundation-ownership-lazy-clock/README.md)
and [grace-carry](../RE-001-i3906-foundation-ownership-grace-carry/README.md)
left the full predicate compilation open. This packet supplies an independently
authored Rust implementation of the **whole caller**, including its lazy-force
argument construction, conversion saturation, both carry guards, date failure,
and signed-date/unsigned-time strict comparison. It executes only that new Rust
against explicit helper contracts. It does not implement the clock or Once.

The two builds produce identical **338-byte** bodies against the original
**433-byte** FDE `0x1547310..0x15474c1`. This is an **extent mismatch**, without
truncation, padding, masks or aligned-byte credit. It closes a missing compiled
caller/model and tests its complete boundary interface; it does not establish
binary or behavioral equivalence to the complete node.

Before choosing this work, current main was searched for `1547310`,
`grace_predicate`, clock/time packets, and the adjacent hour conversion. The hour
identity and duration-magnitude caller already have evidence and were not
reimplemented. The local seed catalogue has no inferred address seeds. The
prior worker packets are present in this branch but were not present in the
initial fetched main; neither was changed.

## Static evidence and ABI

All addresses are ELF virtual addresses; exclusive range, file offset, original
body SHA-256, all 101 decoded instructions, branch edges, RIP references, five
call bindings and compiler relocations are in [observations.json](observations.json).
[Original disassembly](target-disassembly.txt) covers exactly the full FDE,
including the out-of-line force block. It is not copied into executable Rust.

| Call site | RELATIVE slot → target | Caller contract |
| --- | --- | --- |
| `0x154731d` | `0x64e0990 → 0x1629690` | Write 12-byte current stamp before checking lazy state |
| `0x154734f` | `0x64e0f70 → 0x15ed960` | Receive 180.0; return u64 seconds in RAX and u32 fraction in EDX |
| `0x15473aa` | `0x64e0f78 → 0x162a9a0` | Write seconds:u32, nanos:u32, carried seconds:i64 at output +0,+4,+8 |
| `0x1547413` | `0x64e0aa0 → 0x16290d0` | Packed date and truncating carried-seconds/86400 as i32; zero means failure |
| `0x15474b6` | `0x64df9f0 → 0x5c87d50` | State, true, nested context pointer, callback table, Location |

The lazy union starts at `0x64f00f0`, its state at `+16` starts at 3, and the
initial union relocation points to `0x1567a40`. Force takes table `0x63fdb10`
and Location `0x63fdad0`; the previously established selected method is +0x20
(`0x1543fb0`). The force return jumps back to `0x1547331`, **after** the clock
read and state test, and reloads the value. The reconstruction uses explicit
`repr(C)` layouts, a 16-byte union and 24-byte lazy object. The Rust test checks
those offsets and the nested context pointers at the helper boundary.

The complete CFG has a single ordinary return, and the only back edge is this
force return to the value load. Saturation uses the full u128 product/sum before
clamping at i64::MAX; the call to the duration helper is retained even though
the argument is constant. Guard failure skips date-add, while a zero date-add
result selects the same maximum tuple. Both routes still compare current time.
The strict comparator is signed for the packed date, unsigned for seconds and
nanoseconds. Equality and a maximum-date leap fraction return false.

The earlier interval proof establishes that the second accepted carry interval
is strictly inside the first. Consequently changing only the first guard's
endpoint does **not** change this caller's result/call trace: the second guard
rejects the affected input. The behavioral mutation control deliberately keeps
that negative result; the static instruction check still rejects the changed
first branch. The compiled body removes that redundant first carry check;
[compiler disassembly](compiler-disassembly.txt) retains the second check. The
replay checks both absent first-guard constants and both retained second-guard
constants. This explains part of the codegen mismatch; it is not a new range proof.

## Replay and validation

From repository root, offline on Linux x86-64 with Python, Capstone,
pyelftools and pinned rustc 1.95.0:

```sh
python3 research/work-items/RE-001-i3906-foundation-ownership-grace-predicate/replay.py
```

No arguments are required. The replay only creates temporary builds beneath
ignored `work/i3906-next/` and leaves tracked files untouched. `--record` is an
explicit authoring mode, not used for coordinator verification. There are no
Cargo dependencies or downloads; rustc builds run sequentially (one job).
Exact options: `--edition=2021 -C opt-level=3 -C overflow-checks=yes`, with
`--crate-type=lib --emit=obj` for comparisons and `--test` for the contract test.
Tool versions and original stdout are in [validation.txt](validation.txt).

Checks authenticate the entire target before static parsing, require the exact
FDE, resolve all five call slots, recheck the 180.0/fallback/initializer data,
and compare regenerated observations and disassembly. Nine below-hash target
mutations must fail the instruction/edge checks, including redirected calls,
changed comparison signedness, guard conditions and the force return edge;
an interior FDE start is rejected.

The 584 deterministic Rust cases cover all chosen zero/nonzero state classes,
fresh-value reload, clock-before-force ordering, u128 saturation edges,
positive/negative carry bounds, truncation toward zero, both date outcomes,
and comparison boundaries. Clock and force contract panics propagate without
later calls. Seven compiled model mutations fail; the redundant first-guard
endpoint mutation passes and is recorded. Contract outputs outside valid
helper ranges intentionally test caller robustness; they are not asserted
reachable from a valid target timestamp.

`make doctor verify` and `make reproduce` passed; verbose logs are under
`work/i3906-next/`. Full suite/catalogue remain coordinator-owned. No gates,
registries, source modules, existing packets or imports were edited.

## Assumptions and remaining gaps

Helpers return according to the documented boundary ABI; pointers are valid,
nonaliasing where required, and initialization is serialized by the opaque
Once contract. Acquire/Release in the model is conservative: x86 load/store
instructions alone do not prove original source memory order. Mock panics do
not reproduce Once poison, scheduling, clock errors or target unwind behavior.
The tests compare independent Rust to expected contracts, **not target execution**.

Source-level names, original concrete types and codegen choices remain inferred.
Compiler relocations identify external dependencies; they are not resolved to
real helper implementations in this packet. Data/global lowering, register
allocation and full-body size differ. Full helper/data closure, arbitrary
indirect callers, concurrent initialization and whole-component identity remain
open. No acceptance gate is requested. Next: link actual validated helper
implementations and reconcile the complete caller extent/relocations before
claiming identity.
