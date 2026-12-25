# RE-010 #3924 cleanup of the removed market user

Action-dispatch, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 915ab1e4cd5f90d1768a1449e2623a4b804d65a5. MIT probe, Rust sysroot
MIT OR Apache-2.0. Static comparison only. No node or probe execution.

## Reproduce

Repository root, Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33. Use assertions. No Cargo dependencies.
build.sh compiles the rlib and a ThinLTO static library in a fresh work
directory with four codegen units, checked overflow and the RE-002
allocator prefix. The static library is only a source of object files.

```bash
set -eo pipefail
p=research/work-items/RE-010-node115-schedule-cancel-source/market-cleanup
python3 "$p/replay.py" "$(bash "$p/build.sh")" "$(bash "$p/build.sh")" | diff -u "$p/trace.txt" -
sha256sum -c "$p/MANIFEST.sha256"
```

## Evidence

The sibling market-removal packet ended at a cleanup callback.
RE-002-node115-harness-rematch-05/census.json flags reference one
of seven as different in both cleanup functions based on the label of
0x24722c0. This experiment follows that exact relocation from a new
typed build into its own BTreeMap drop symbol. Both outer bodies have
the same unplaced hash as the prior census candidate.

The calls at ELF VAs 0x23e3623 and 0x23e3ae3 reach 0x243a250 and
0x243a2c0. Each first drops the index tree at +64, conditionally frees
capacity times eight from +0 via slot 0x64df4a0, then tail jumps to
cleanup of +32. The exceptional path repeats both latter operations
then resumes unwind. probe.rs uses the order of field declarations for
destruction and verifies actual offsets at compile time. A deque models
the first allocation. Its precise container and the nested payload
types are layout hypotheses. The probe is independent of the decoded
Orders type, which still carries an opaque prefix.

## Implementation and comparison

trace.txt records full FDE bytes, unplaced symbols, every raw difference,
RELA records, placement hashes and disassembly. Two independent builds
agree. The replay evaluates S + A - P for PLT32 and PC32 and uses the
slot address for GOTPCREL. All addends are -4. Target bindings are
conditional on the observed call sites. No masks or instruction edits.

| ELF VA | Before placement | After placement | Single-bit changes rejected |
| --- | ---: | ---: | ---: |
| 0x243a250 | 86/112 | 112/112 | 112 |
| 0x243a2c0 | 85/112 | 112/112 | 112 |
| 0x24722c0 | 692/730 | 716/730 | 730 |

At +67 and +428 the compiler clears EAX before moving RBX into RDI.
The target reverses those operations. These MOVs have disjoint writes,
no read of the other's destination and no flags or memory effects.
No internal direct branch enters a pair midway. The replay checks both
specific schedules and equality everywhere else after placement. The
helper still has 14 differing bytes. The 24-byte location at 0x642fba8
agrees down to line 600 column 48, with a source absolute relocation
and a target RELATIVE addend to 0x43a956. The referenced 95 bytes
agree. The source section has a further NUL outside the Rust string.

## Results and limitations

The first edge is consistent with destruction of the index set despite
the prior symbol label discrepancy. This is local instruction evidence,
not a unique type recovery. The two additional-map destinations
0x242dfc0 and 0x242e150 have 388-byte FDEs versus a 568-byte probe
symbol. No aligned comparison for these. The projection leaves allocator
internals, unwind tables, nested ownership and global linking open.
No new registration or gate requested. Preserve existing foundation
windows. Next compare the +32 destructor's calls to 0x24fc7a0 and
0x244b6e0 against a specialization with separate deque drop glue.
