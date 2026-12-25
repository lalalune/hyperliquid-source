# RE-007 · #3916 · Owned Rayon joins and the empty-state filter

Linux x86-64 node #115 only. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original base `73eb63e2fdfedda0ee6f19f0279163ceaad502af` in
lalalune/hyperliquid-source. MIT reconstruction, non-UI. Addresses below are
ELF virtual addresses with exclusive ends. The captured node is static input.

**What changed** — The Rust build now reaches the full 1,618-byte extent of
both 20-byte-result joins. The previous [stack stride build](../RE-002-rayon-stack-strides/README.md)
reported 1,250 bytes for their parents. Changing how the owned-pair filter
tests the two lengths fixes the two operand differences in its six-instruction
selection sequence at both call targets. The three complete joins still fail
identity. The control-flow comparison below resolves where the missing
unwind jumps lead in each build.

## Evidence

| Join extent | Recursive bridge | Worker callback | FDE | Exception table |
| --- | --- | --- | --- | --- |
| `0x2955920..0x2955f72` | `0x29fbe00` | `0x2a15850` | `0x115bd0c` | `0x244530` |
| `0x2951590..0x2951be2` | `0x29fa380` | `0x2a18220` | `0x115b874` | `0x243f00` |
| `0x2951bf0..0x2952242` | `0x29f9d30` | `0x2a153d0` | `0x115b8c8` | `0x243f84` |

The join takes its callback address at +0x103. Both recursive calls at
+0x1b8 and +0x392 and the callback's call at +0x5a target that row's
bridge. Each bridge calls back into its join at `0x29fc05e`, `0x29fa5de`
or `0x29f9eb7`, respectively. Replay checks the cycle independently in
the linked Rust and #115. It follows the actual compiler symbols and ELF
edges. The two 20-byte targets share a single compiler instantiation with
distinct placements. We have no evidence of their original nominal types.

### A concrete change in the recursive bridge

[prune.rs](prune.rs) takes ownership of a Vec of reference pairs. It selects
a 20-byte key when two 64-bit words of its state are zero. The offsets and
strides come from the decoded bridges and agree with the existing
[book prune analysis](../RE-006-user-states-prune-115/README.md). The earlier
stack-stride probe used a borrowed slice. The code here keeps two of the
linked-list users from the [cleanup probe](../RE-012-node115-tcp-write-polls/cleanup-tail/src/main.rs)
to influence partitioning in the small driver.

| Rust condition | First and second machine reads | Raw agreement at each site |
| --- | --- | --- |
| `(state[7] \| state[10]) == 0` | +80 then +56 | 18/20 B |
| `state[10] == 0 && state[7] == 0` | +56 then +80 | **20/20 B** |

In both #115 helpers the sequence loads the state reference, reads two
words with MOV and OR, skips to the 16-byte input advance if nonzero,
then loads the key reference and the last four key bytes. The ranges are
`0x29fbe9d..0x29fbeb1` and `0x29fa41d..0x29fa431`. The before build
differs at +7 and +11. The new bytes agree in both unlinked and linked
compiler output, with zero relocations in the sequence. Corresponding
compiler offsets move from +0x92 to +0x97. No sequence was spliced into
a body. Separate checks cover the 16-byte key load and both output
stores. The full bridges are still **839 vs 1,079** bytes. There is no
aligned comparison or coverage request for these fragments. Scratch trials
reversing the OR operands or testing word 7 first with `&&` retained the
wrong machine read order. The compiler result cannot identify the original
source expression.

### Whole-join comparisons

| Start | Raw equal | Equal outside object relocations | Equal after placement |
| --- | ---: | ---: | ---: |
| `0x2955920` | 1,354/1,618 | 1,345/1,470 | 1,445/1,618 |
| `0x2951590` | 1,354/1,618 | 1,345/1,470 | 1,446/1,618 |
| `0x2951bf0` | 1,354/1,618 | 1,345/1,470 | 1,445/1,618 |

All three are unmatched. Each full object STT_FUNC and its FDE agree
in length with #115. The 63 CFI bytes following the FDE augmentation
match in each case. The CIE and final linked frame layout remain open.
The two compiler bodies differ at +0x404, +0x408, +0x646 and +0x64a.
The paired shifts and LEAs multiply allocation capacity by 20 or 24
in the normal and exceptional destruction loops. Substituting the other
type adds exactly those four fixed mismatches. The revised filter leaves
the unplaced join unchanged.

Only the middle comparison excludes bytes. It excludes the 37 four-byte
RELA fields at their **source offsets**, comprising 8 PC32, 9 PLT32,
18 GOTPCREL and 2 TPOFF32 fields. Some offsets differ from the target's
after the missing jumps. Placement uses the symbol roles in [verify.py](verify.py),
the destination minus the field VA plus addend −4, and the TLS displacement
−1120 plus addends 0 and 8. It verifies symbol-zero RELATIVE targets of
the GOT slots, the panic literal and the six file suffixes, lines and
columns. The linked Rust GOT entries resolve to the corresponding static
symbols. Its two TLS fields are −32 and −24, checked against the local
panic counter symbol and PT_TLS size. Both ELF files resolve their PLT
stub through a JUMP_SLOT for `_Unwind_Resume`. Full path lengths may
differ. The destination VAs and TLS offsets are #115-based placement
assumptions. They do not predict the link map independently. The last
column counts every byte at its original offset. No branch, padding or
instruction mask applies there.

### Does the absent pair of jumps change cleanup?

The [earlier 24-byte probe](../RE-012-node115-tcp-write-polls/README.md)
already achieved this size and the same 125 fixed differences at
`0x2951bf0`. Its diagnostic skipped a region near the jump insertion.
[Join ownership](../RE-007-i3916-risk-ownership-join-unwind-r9/README.md)
already describes that target's unwind actions. The new test checks all
three *compiled* joins through both normal and exceptional edges, covering
every decoded instruction, all 37 operands, all calls and the entire
19-row call-site table per join.

* Both extra #115 instructions are unconditional jumps at +0x562 and
  +0x564 to +0x5b4. The first receives subtraction overflow, the second
  receives the right recursive call. The unwrap failure goes directly
  to +0x5b4. All three source call sites use +0x5b0. This cleanup drops
  the copied job result and the left list, then bypasses the pending job.
  The left call retains action 3 and the right call retains action zero.
* The separate structural check maps source offsets in
  `[0x562,0x610)` forward by four. The preceding transfer jumps away.
  A 14-byte NOP at +0x602 becomes a 10-byte NOP at +0x606. Both end at
  +0x610. This accounts for 358 source and 360 target instructions.
  All 56 source branch destinations correspond. The two extra jumps
  are validated separately. Every other instruction must agree in bytes
  outside the checked branch or relocation fields.
* Only 110/132 exception-table bytes match raw. After mapping both
  endpoints of each protected range, all 19 actions and effective landing
  destinations agree. The two divergent direct pad selections are checked
  explicitly. All 30 calls select corresponding rows, including three
  without any row. Those remain distinct from explicit zero-pad entries.
  This accounts for the observed cleanup routing without claiming machine
  identity, scheduler equivalence or execution of any captured instruction.

## Replay

From the repository root with Python 3.14.10, Capstone 5.0.7, Rust and
Cargo 1.95.0, LLVM 22.1.2, GCC 16.2.1 and GNU make on Linux x86-64, run

```sh
P=research/work-items/RE-007-node115-i3916-step2-a
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[build.py](build.py) stages the existing
[mark harness](../../../src/node115-risk-mark-collect/Cargo.toml)
and lock in two fresh directories in `work/i3916-step2-a/`. It uses the
RE-012 probe's upstream px fixture and its vendored crossbeam-deque
0.8.5 choice, replacing 0.8.8 in the staged path and lock. The checked
deque locations are lines 64 and 407. Rayon is 1.10.0, rayon-core
1.12.1 and tikv-jemallocator 0.6.0 with the real prefixed native build.
Release builds use overflow checks, opt-level 3, ThinLTO, two dependency
codegen units and four driver units. Each clean run builds the before and
after filters and the existing owned-Vec mark probe with its five list users.
Only these independent Rust fixtures run, with one Rayon worker. Cargo uses
one job, offline and locked. No checkout edits are needed for these choices.

The split replay used here retains the two builds for inspection.
`python3 -B "$P/build.py"` prints a pair directory on its first line.
Pass it to `python3 -B "$P/verify.py" --pair <directory>`. Adding `--write`
regenerates the three generated packet files. No HEAD comparison or live
registry state enters replay. [offline.log](offline.log) records the
commands, builds, warnings and tests.

Each filter runs 13 input lengths from empty to 1,025 and checks the
ordered keys and uniqueness. The mark driver is a smoke run only.
The static checker derives the selected fixture indices from the actual
instruction displacements and checks all 16 pairs of zero, one, the high
bit and the largest u64. It detects 20 byte flips per filter sequence.
Each join rejects 37 field flips, nine instruction changes, four exception
table edits, truncation, shifted bounds, overlapping or omitted fields,
the wrong bridge and the other stride. Early scratch failures included
selecting patched dependencies as workspace members and a linker wrapper
using the wrong argument flavor. Final builds use the ordinary Cargo binary
target and saved objects. An early verifier confused the nested list in the
job symbol with list drop. It now requires the distinct roles and counts.

## Scope and handoff

The live registry at the original base contained the 1,218-byte
[mark join](../RE-007-node115-risk-mark-collect/README.md) extent mismatch
and neither 20-byte join. The seed catalogue was empty. Prior i3916-a/b
and pair-a/b address ADL, stored-price refusal, spot selector and margin
unwind. Intervening work including `9187f499dda` registers the 647-byte
[mark fold](../RE-007-risk-mark-115/README.md). That fold, the other
worker's fold work, existing worker callbacks and all previously registered
callees are excluded. Rechecking the live registry at
`84a4baf3e7cf2191f7e6b0f1a262c3c94e6255cb` found the same status for
the three joins. The intervening [parallel joins packet](../RE-001-node115-parallel-joins/README.md)
compares the owned-Vec caller `0x2a03d80` and lists `0x29f9d30` as
an 808-byte callee at relocation offset 151. The caller is excluded
here. The mark bridge remains 638 vs 808 bytes here.

[bodies.bin](bodies.bin) contains two complete unplaced compiler bodies.
[records.json](records.json) retains both hashes, raw differences,
source and placed operands, linked results, CFI, call-site bytes and
instruction traces. In each trace the fields are source and target offsets,
placed and target hex, then mnemonic. All numbers in JSON are decimal
unless prefixed. The [candidate rows](candidates.json) have dependency
`vendored-crates`. The two 20-byte users belong to the book prune path.
Only the 24-byte user is allocated to risk. Treat that last row as an
alternative to the existing unmatched mark join and count its extent once.
No registry edits, first-party byte credit, PR, progress or gate request.
The coordinator owns the repository-wide checks. The open PR rule was
reviewed locally. No network or external issue/PR query was made.

Next isolate how the inline right-hand call obtains its own landing
pad while keeping the list destructor outlined. The linked helper
bodies, TLS ownership, allocation internals, possible panics and actual
worker interleavings remain outside the proved comparison.

Records note (2026-12-23): linked addresses, linked hex and hashed symbol names in
[records.json](records.json) depend on the checkout path, because Cargo hashes path
dependencies by absolute path and the link order follows the symbol names. verify.py
therefore checks records.json without the linked_* and symbol fields; every other field,
bodies.bin and candidates.json must reproduce byte for byte.
