# RE-001 #3906 · The shell worker handoff at 0x2b3c9d0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation, vendored-crates dependency, as for 0x2b3b6d0 in
RE-001-node115-foundation-blocking-handoff. Baseline 1ea4c907f5
plus RE-001-foundation-shell-wait-2c7fa40. Four full dependency comparisons,
1,771/2,018 bytes raw and 1,771/1,771 outside verified fields. No first-party or gate credit requested.

## Evidence

ELF VAs. The calls at 0x2c7fb66 in 0x2c7fa40 and 0x2a913a6 in
0x2a91280 both reach [0x2b3c9d0,0x2b3ccb6), FDE 0x1182a80.
The following interpretation uses the symbols and table from
two independent output directories, recorded in offline.log.

The call through 0x64e0848 takes the location passed in RSI.
The locked exchange-add on the word reached through 0x64e16c0
retries on zero. That word at 0x64fee40 is consistent with Tokio's
next task ID. The instructions copy 32 bytes from the capture, set
the initial task state to 0xcc and install table 0x6449b00. They
request 256 bytes with allocator flags 7, check the pointer, copy
256 bytes and call through 0x64e7718 to 0x5cf5100. The rebuilt
symbol is Spawner::spawn_task. The panic path uses the 33-byte
format at 0x431a60 and the I/O error Display slot at 0x64df4b0.

The seven table entries resolve through ELF relative relocations.
The compiled symbol order maps them to poll 0x2b1d460, schedule
0x2b2d620, dealloc 0x2b2d580, try_read_output 0x2b15630,
drop_join_handle_slow 0x2b19230, drop_abort_handle 0x2b17ab0 and
shutdown 0x2b2f8d0. The final three words are trailer, scheduler
and task ID offsets 96, 32 and 48. The neighboring scheduler
handoff table at 0x6449ec0 has trailer offset 88. The table order
and data agree with the Rust shell request model. This does not
prove the worker or each method implementation.

## Implementation and comparison

build.sh uses the locked RE-001-node115-foundation-blocking
and RE-001-node115-foundation-occurrences dependencies. It adapts
the handoff build from 64667fec4e by adding the independently
authored shell module from RE-001-foundation-shell-wait-2c7fa40,
using the existing allocator and retaining the shell poll alongside
the earlier blocking examples. The driver keeps the I/O destructor
address available. The worker is an opaque capture and return-layout
model. No exact original dependency graph or compiler flags are
inferred from this experiment.

Two builds reproduce 654/742 bytes raw and 654/654 outside exactly
22 four-byte PC32, PLT32 and GOTPCREL fields, each with addend -4.
bodies.bin is the unlinked post-ThinLTO function. census.json contains
the full comparison, destinations and LSDA. The verifier checks
the two imports, resolved GOT entries, direct callees, literal,
table bytes, method relocations and incoming calls separately.
The 80 LSDA bytes at 0x265fcc agree. The unwind comparison checks
CIE 0x103d604 and the FDE outside the personality, CIE reference,
initial address and LSDA address fields. The personality slot is
0x64efa28. See RE-001-node115-foundation-json-time/replay.py.

The 209-byte I/O destructor 0x2ab0780 matches 189/189 outside
five fields. Runtime Handle cleanup 0x2ab55b0 matches 35/35 outside
two and calls through the same pair 0x64dfdc8 and 0x64dfdb8 in the
same order as the spawn. The Cell cleanup at 0x2aaf700 is 194 bytes
versus 229 compiled. These are supplemental checks only.

The isolated shell driver with the same dependencies and explicit
I/O destructor retention also emits a 742-byte function. It matches
653/654 outside fields. At +0x28c its MOV reads the stack slot while
the captured LEA takes its address. The distinction affects the
cleanup call at +0x290. The verifier rejects single-bit changes at
every byte, short and extended bodies and a shifted start. Replacing
the task table with 0x6449ec0, exchanging the Arc targets or calling
the scheduler Cell cleanup 0x2aba1d0 still passes masked comparison
and fails the destination check.

## Result layout and the poll's two table calls

result.sh uses the same shell module with anyhow::Result<()> in
place of Option<Box<String>> and a formatted anyhow error. The
dependency is the locked anyhow 1.0.86 from the foundation-time-errors
probe. This is a new layout hypothesis. The indirect drop on the
success arm at 0x2aae243 and the previously compiled join diagnostic
motivate the one-word error. Neither establishes its nominal type.

| Start | End exclusive | FDE | Role | Units | Raw | Outside fields | LSDA bytes |
|---|---|---|---|---|---|---|---|
| 0x2aae1b0 | 0x2aae280 | 0x1175e74 | Stage drop | 4 | 192/208 | 192/192 | 16 |
| 0x2b15630 | 0x2b157a9 | 0x117dc38 | try_read_output | 1 | 337/377 | 337/337 | 52 |
| 0x2b19230 | 0x2b194e3 | 0x117ec10 | drop_join_handle_slow | 1 | 588/691 | 588/588 | 84 |

The first is core::ptr::drop_in_place, assigned to rust-core as
for the Cell comparison in RE-001-node115-wave20-unattributed-a-census.
The other two are Tokio methods. The table at 0x6449b00 selects them
at +24 and +32. In the new four-unit build the spawn still qualifies
and its Cell destructor matches 156/194 raw and 154/154 outside
fields, including 52 LSDA bytes. The target calls 0x2aae1b0 from
0x2aaf724 and 0x2aaf76e with the field at +56. At 0x2aae1b0 state
0 drops the optional pending capture, checking the capacity sentinel
and zero. State 1 splits a returned value from the join failure.
The latter handles an optional erased payload, destructor, size
and alignment. The equal-sized CoreStage control only matches
95/192 outside fields.

The output reader calls through 0x64dfe80 to 0x5cdb250. Its invalid
state message at 0x6068d2 and the core.rs 427:22 site agree. The
slow release tests the join-interest and reference-count invariants,
using state.rs 387:13 and 502:9. The verifier compares the two
assertions, filename suffixes, lines and columns. Build directory
prefixes and lengths differ. All three additional functions have
matching unwind records using the same CIE and FDE exclusions as
the spawn. These are separate function comparisons. The Cell
destructor and both table methods reference a 199-byte Stage
instance in their builds. The qualifying 208-byte Stage is a
separate compiler instance. These builds leave that link unresolved.

In particular the 199-byte variant uses TEST and signed JLE on
the capture capacity. The target at +0x68 uses MOV, NEG, JO and
JAE. Zero and the 0x8000000000000000 sentinel skip release in both
and 1 through signed MAX reach the buffer release. On larger unsigned
bit patterns above that sentinel the shorter form also skips release.
check.py verifies the instructions and tests both predicates at the
boundaries. This is a static comparison of the branch conditions.
It does not imply that those extra bit patterns are reachable.

The Stage and reader use 4 and 10 ordinary PC-relative fields.
The release uses 22 ordinary fields and three thread-local fields.
At +0x5b the GOTTPOFF field has displacement -0x1130 and the
gottpoff-ie-le rewrite changes 4c 8b 25 to 49 c7 c4. The two
TPOFF32 fields at +0x229 and +0x234 have base -0x460 and addends
0 and 8. The verifier checks the FS instructions, the displacements
and the slow path at 0x5c9f140. Each one-bit mutation at every byte
of these functions fails either the destination check or the body
comparison, including its named relaxation and TLS checks.

## Reproduce

Run from repository root on Linux x86-64 with Python 3.12.3,
Capstone 5.0.7, rustc 1.95.0 (59807616e), LLVM 22.1.2 and the locked
Cargo dependencies cached. Static ELF reads and compilation only.
The Tokio 1.53.1 dependency build uses 64 codegen units. The driver
and probe use four, checked overflow, optimization level 3, PIC for
the library, ThinLTO for the driver and saved objects. No captured
or rebuilt program is run.

```sh
p=research/work-items/RE-001-foundation-shell-spawn-2b3c9d0
d=$(mktemp -d "$PWD/work/spawn.XXXXXXXX")
bash "$p/build.sh" "$d/a"
bash "$p/build.sh" "$d/b"
bash "$p/build.sh" "$d/a" --alone
bash "$p/result.sh" "$d/a"
bash "$p/result.sh" "$d/b"
python3 -B "$p/check.py" "$d/a/combined" "$d/b/combined" "$d/a/alone" >"$d/log"
cmp "$p/offline.log" "$d/log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
objdump -d -Mintel --start-address=0x2b3c9d0 --stop-address=0x2b3ccb6 artifacts/node/115/hl-node
```

Use --write on check.py for initial generation. Remaining gaps
include helper identity, the actual closure, type parameters, table
method bodies, final placement, other unwind paths and whole ELF.
Next test whether the destructor partition can reproduce the 208-byte
Stage at the actual object call targets and recover poll 0x2b1d460.
