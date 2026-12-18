# RE-001 #3906 · What suspends at 0x2c7fa40?

Foundation, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 3fa7fb07e4. The full poll body qualifies with relocations.
The worker's behavior and result type are unresolved. No gate requested.

## Evidence

All addresses are ELF VAs. The calls at 0x2cbb490 in 0x2cb6500 and
0x2aefef6 in 0x2aeaef0 reach the following extents, respectively.

| Start | End exclusive | FDE | LSDA | Raw equal | Outside fields |
|---|---|---|---|---|---|
| 0x2c7fa40 | 0x2c7fd80 | 0x118e4fc | 0x270924 | 711/832 | 708/708 |
| 0x2a91280 | 0x2a915c0 | 0x116fe70 | 0x255e40 | 713/832 | 708/708 |

The three dispatches load bytes at frame offsets 0xa0, 0x98 and 0x90.
The linked table entries, relative to each poll start, are below. The
state names are inferred from the Rust comparison and the separate
resumed and resumed-after-panic paths. Each target is an instruction
boundary and each entry agrees with the corresponding object relocation.

| Frame byte | Table in first / second poll | Initial | Complete | Panicked | Pending |
|---|---|---|---|---|---|
| 0xa0 | 0x60afb0 / 0x603388 | +0x2b | +0x244 | +0x237 | +0x56 |
| 0x98 | 0x60afc0 / 0x603398 | +0x78 | +0x275 | +0x261 | +0x1fe |
| 0x90 | 0x60afd0 / 0x6033a8 | +0x22a | +0x298 | +0x289 | +0x132 |

Resume diagnostics reference base/src/shell.rs at 48:49 and 126:52
and base/src/lu.rs at 111:16. The spawn location is lu.rs at 116:5.
At +0x85 the load reads a byte at request +24. The next load reads
the length at +16. A zero length selects pointer 1, otherwise the poll
allocates and copies from the pointer at +8. The 16 bytes at 0x451330
spell async_wait_inner. The call at +0x126 to 0x2b3c9d0 leaves the handle
at frame +0x88. The pending path after calling 0x2e4adb0 at +0x144 sets
all three states to 3. Resumption at +0x132 reuses the handle.

On readiness the task release compares 0xcc and writes 0x84 with
lock cmpxchg at +0x188. Failure takes the indirect call through the
table at task +0x10, slot +0x20. On a nonzero result word the call
at +0x1b3 receives the name reference and a three-word value. The
inner states become 1 and the original allocation is conditionally
released. The Rust model interprets this as a blocking Tokio task,
a JoinHandle poll and a JoinError conversion. See also the static
paths in RE-005-node115-gate-checkers and the JoinHandle work in
RE-002-node115-tokio-join-handle-polls-link.

## Implementation and comparison

main.rs independently models an owned request, a borrowing inner
future and a blocking helper taking closure then name. The String,
flag and Option<Box<String>> are layout hypotheses. The opaque worker
only retains the capture. The formatted error models the observed
calling convention. Neither is an implementation of the shell command.
The probe uses Tokio 1.53.1 and tikv-jemallocator 0.6.0 from the locked
RE-001-node115-foundation-spawn-wrapper crate (64667fec4e). build.sh
checks its manifest and uses a fresh source tree for each build.

Only the first poll is registered. The second has different tables,
diagnostic pointers, error conversion and both drop targets. Its full
comparison is under unregistered_comparison in census.json. Both
unlinked builds reproduce the same body, field records and helper
hashes. The mask is exactly 31 four-byte ELF PC32, PLT32 or GOTPCREL
operands. The second and third table references have addends 12 and
28, all others -4. offline.log gives every field VA, kind, addend,
destination and interpretation. bodies.bin holds the compiler output.
The 88 LSDA bytes agree exactly for each. The replay from
RE-001-node115-foundation-json-time (1c51b4e4da) checks CIE and FDE
bytes excluding the personality, CIE link, initial PC and LSDA pointer
fields. Both use CIE 0x103d604 and personality slot 0x64efa28.

The two cleanup calls on unwind at +0x2f3 and +0x305 match the compiled
blocking and inner future drops respectively. The first pair at
0x2c93260 and 0x2aaab40 agrees on 58/62 raw and 58/58 outside fields.
The second at 0x2ca6960 and 0x2ac30e0 agrees on 65/69 raw and 65/65
outside fields. Each references 0x64df4a0 resolving to 0x635de30.
No drop credit here. Prior comparisons, including the negative
tokio::fs::read models, are left intact.

The spawned task helper is 879 compiled versus 742 target bytes.
The handle poll is 362 versus 327 here. See the separate placement
of 0x2e4adb0 in RE-002-node115-tokio-join-handle-polls-link.
Our converters at 0x2c7f720 and 0x2a90e10 are 292 versus 227.
As an independent check, both destinations match the registered
archive diagnostic from 0x29b0880 on 195 bytes raw and 187/187
outside fields. check.py replays both RE-001-node115-exact-copy-registration
source slices, hashes and all ten referents per converter. No credit
for these earlier matches.

The spawn helper takes the table address 0x6449b00 at 0x2b3ca87.
The probe's corresponding table has seven code relocations followed
by three matching offsets, trailer 96, scheduler 32 and ID 48. See
Tokio runtime/task/raw.rs. In particular the +0x20 call on failed
release maps to drop_join_handle_slow at 0x2b19230. The schedule
entry 0x2b2d620 matches 17/21 raw and 17/17 outside a call through
0x64e64c8 to 0x5cee190. The other six entries differ in length.
Several compiled entries are five-byte jumps. The mapping gives
candidate roles, without proving those implementations. See
offline.log for all addresses and lengths.

The spawn helper, task implementations, exact source location objects
in the probe, final linked relocations, other unwind paths and whole
ELF remain open. Next test whether the multithreaded scheduler and
different inlining choices reproduce the 742-byte spawn helper and
the slow handle release.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 (59807616e), LLVM 22.1.2. Release ThinLTO, opt-level 3,
16 codegen units, checked overflow, v0 symbols, saved objects, locked
offline dependencies, four jobs. Static reads and compilation only.
No program under comparison runs.

```sh
p=research/work-items/RE-001-foundation-shell-wait-2c7fa40
d=$(mktemp -d work/wait.XXXXXXXX)
bash "$p/build.sh" "$d/a"
bash "$p/build.sh" "$d/b"
bash "$p/build.sh" "$d/reversed" --reverse
python3 -B "$p/check.py" "$d/a" "$d/b" "$d/reversed" >"$d/log"
cmp "$p/offline.log" "$d/log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
objdump -d -Mintel --start-address=0x2c7fa40 --stop-address=0x2c7fd80 artifacts/node/115/hl-node
```

Initial generation adds --write to check.py. Reversing the argument
order preserves 832 bytes but matches 681 raw and 678/708 outside
fields. For each poll, the verifier rejects truncation, extension,
a one-byte shift and a one-bit mutation at every byte. Swapping the
peer table, spawn location, converter or either cleanup destination
still passes masked comparison and fails the separate address test.
