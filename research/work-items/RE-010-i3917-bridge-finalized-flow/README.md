# RE-010 #3917 · Where the finalized-vote tracker rebuild diverges

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses throughout. Bridge2 uses this l1-shared tracker.
Baseline 44136e308d plus [the fifth tracker specialization](../RE-010-i3917-bridge-finalized-count/)
and [the exception decoder](../RE-010-i3917-bridge-entry-unwind/).
This is a failed full-body comparison with a positive result for the
ordering and destinations of branches and cleanup paths. No registration,
aligned byte count, gate change or runtime claim.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33 run

```sh
p=research/work-items/RE-010-i3917-bridge-finalized-flow
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 python3 -B "$p/compare.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x368c5b0 --stop-address=0x368d379 artifacts/node/115/hl-node
```

The verifier builds the locked probe twice offline, with overflow checks,
ThinLTO, optimization level 3 and retained link relocations. It uses the
default iterator hint. Only authored tests execute. The test debug and
incremental settings reduce scratch space after an earlier disk-full
failure. [offline.log](offline.log) records the replay. The verifier
checks the entire linked [compiler symbol](body.bin) and
[records](records.json) against both builds. Pass `--write` to regenerate.

## Observations

The call at 0x3f0eb42 in the FDE starting at 0x3f0eb10 reaches
0x368c5b0..0x368d379. Its FDE at 0x11eecc4 spans 3,529 bytes of code
(715 instructions). The linked Rust a368c5b0 spans 3,528 bytes
(716 instructions). Neither side is padded, truncated or patched.

All 97 jumps, 33 calls, three RIP-relative location loads, one return
and one UD2 occur in the same order. The first 80 of those 135
instructions have identical start offsets. The remaining 55 start
one byte earlier in the probe. The transition falls between the ring
lookup at 0x368cd95 and the map entry call at 0x368cdce.

| Copy interval | First loads | Bytes before the common tail | Interval bytes |
| --- | --- | ---: | ---: |
| Node 0x368cd9a..0x368cdce | two aligned loads at stack offsets 0xa0 and 0xb0 | 18 | 52 |
| Probe 0x7e33a..0x7e36d | pointer from stack offset 0xd0, then two unaligned loads through it | 17 | 51 |

The next five instructions agree byte for byte, including stores to
stack offsets 0x140 and 0x130 and the address passed in RDX. The
records retain each instruction and its bytes. Other differences
remain, including the stack allocation (0x338 versus 0x328) and
the order of result copies around 0x368cffb. The one-byte extent
difference does not measure the number of different instruction bytes.

The last LLVM GlobalDCE dump for the probe explains the extra load.
The first 32-byte copy reads argument %3 into %29 for binary_search_by.
The copy into %19 for entry reads %3 again. The four relevant IR lines
are in records.json under probe_copy_ir. The verifier requests
`-filter-print-funcs=a368c5b0` and `-print-after=globaldce` in a third
compile and checks that all 3,528 linked bytes stay unchanged. These
operands describe the probe. The node loads both halves from the stack
location just passed to the lookup. Its IR and original types are unknown.

## Branches, references and exceptions

The comparison orders the union of jump sources and destinations,
call and location sites, return, trap, function endpoints, protected
range endpoints and landing pads in each image. It compares branch
mnemonics and destination indices, preserving coincident addresses.
It also compares the reference kinds and repeated-destination pattern.
All 36 probe displacements have matching .rela.text entries, 25 direct
calls, eight GOT calls and three data addresses. The verifier checks
the direct callee family, FDE and probe symbol size, and follows both
PLT jumps to _Unwind_Resume. The two library locations agree at
alloc/src/collections/btree/map.rs line 306 column 46. The first-party
location at 0x6468b38 names l1/src/raw_signature_tracker.rs line 231
column 9. The probe names its own main.rs. The target is stripped.
Matching a probe name to a target address is a hypothesis about that
call boundary.

The 68-byte LSDA at 0x2ba32c and the probe table both have nine
records. The first protected range in the node starts at offset 231
and spans 2,133 bytes. Its probe counterpart spans 2,132. All 29
protected calls have corresponding pads and action codes. Of these,
21 share pad 0x368d339. The second tree and deque clone calls at
0x368cf82 and 0x368cf95 share 0x368d337. The two calls through
0x64df830 at 0x368d319 and 0x368d328 have distinct pads 0x368d353
and 0x368d33b. The cleanup calls at 0x368d346 and 0x368d366 have
action 1 and lead to 0x368d34d and 0x368d373. Raw table bytes and
frame instructions differ.

## Controls and limits

The tests redirect each jump to another recorded instruction, remove
each reference, substitute a wrong binding, redirect each protected
call to its own site and mutate each recorded copy instruction.
All 213 changes fail. The ordered comparison skips intervening ordinary
instructions. It cannot establish value flow or semantic equivalence.

Five direct callees have different sizes in this build. In target and
probe order they are 0x36dae30 (842/392), 0x3f161e0 (451/460),
0x3f17320 (407/425), 0x3cdf6b0 (996/1122) and 0x3dbacc0 (834/806).
The [separate collector experiment](../RE-010-i3917-bridge-finalized-count/)
reproduces the last extent. Equal extents elsewhere do not close
helper bytes. Data, vtables, personality code, transitive calls and
integrated linkage remain open. Next test whether a different boundary around add_one keeps the
local digest as the source for both the entry and the status store.

## Equal-length experiment at 0x368c5b0

On base 80ec0ff75d, [result.py](result.py) rebuilds the same Rust source
with one extra driver option, `-C llvm-args=-memssa-check-limit=40`.
This limits the work LLVM does when following memory definitions.
It is an experimental setting. The original compiler options are unknown.
Run from the repository root with the tool versions above.

```sh
p=research/work-items/RE-010-i3917-bridge-finalized-flow
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3 python3 -B "$p/result.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x368cffb --stop-address=0x368d0b8 artifacts/node/115/hl-node
```

Two fresh builds each first reproduce the original 3,528-byte negative
control. The second compilation in each build produces the same unmodified
[linked function](result.bin) at 0x7db10. Add `--write` to regenerate
it and [result.json](result.json), which includes both body hashes, raw
difference offsets, all operands and the two instruction sequences.
The complete FDEs now contain 715 instructions each. All 135 transfer
and location sites align, including both ends of the copy at 0x368cd9a.
All 36 displacement offsets agree. The comparison resolves and checks
the four-byte references against the linked images and uses the same
family, slot and data constraints as above. The 84-byte FDE and 32-byte
CIE agree after checking and excluding their four-byte links at FDE
offsets 4, 8, 17 and CIE offset 19. The 68-byte LSDA agrees in full.

| Comparison | Equal | Compared |
| --- | ---: | ---: |
| Complete function, raw | 3,330 | 3,529 |
| Outside 36 RELA fields | 3,320 | 3,385 |

One unmatched window, zero raw-equal and zero relocation-qualified.
No registry change. The 65 non-relocation differences all occur within
0x368cffb..0x368d06e. The node starts with the digest and the probe
starts with the first map fragment. Each uses 15 instructions over
115 bytes. No relocation or normalization covers this block.

### Result assembly

The verifier decodes the two straight-line blocks and tracks each byte
as its initial stack offset. It checks that no jump enters the interior,
aligned vector moves have aligned addresses given a 16-byte aligned
stack, and the exact same 80 bytes reach the following destinations.
Offsets are relative to RSP. Field names are inferred from the Rust type.

| Input | Output | Bytes | Interpretation |
| --- | --- | ---: | --- |
| +0xa0 | +0x270 | 32 | Digest |
| +0x138 | +0x230 | 24 | First map after its head word |
| +0x110 | +0x1d0 | 24 | Second map after its head word |

The scratch register differences at the exit matter. The probe leaves
RDX pointing at +0x138 while the node preserves its incoming RDX. RCX
and XMM0 also differ. The verifier follows both successors until the
first full overwrite or call. On the fall-through path from 0x368d08b,
RCX, RDX, XMM0 and XMM1 have all been overwritten by the end of the load
at 0x368d0b4. On the back edge the conservative scan reaches calls at
0x368c69c and 0x368c86d with RDX outstanding, and 0x368d28b with the
vector temporaries outstanding. No intervening explicit read was seen.
This scan does not establish path feasibility or the callees' register
contracts. It assumes valid stack storage and ordinary memory.

[Replay output](result.log) includes both builds and negative controls.
They reject a truncated function, each omitted relocation, a one-bit
change at each of the 3,414 positions outside the differing block,
and changed stack displacements within the block on both sides.
The branch, binding and landing-pad controls run again. These checks
establish the local stack transfer only. The different bytes, first-party
Location, helper extents, indirect dependencies, data and integrated
layout remain open. Next compare LLVM's lowering of the two 24-byte
copies before and after scalar replacement of aggregates.

## Can the differing registers reach another call?

On 591b08e54d, [decision.py](decision.py) follows the condition at
0x368d08b in the two 3,529-byte builds above. On ordinary successful
clones of valid maps, this branch falls through. All four scratch
registers are then overwritten before use. This resolves the call
frontier of the local copy comparison under the assumptions below.
The 65 different bytes remain.

From the repository root with the same tools, run

```sh
p=research/work-items/RE-010-i3917-bridge-finalized-flow
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3 python3 -B "$p/decision.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x368ce70 --stop-address=0x368d0b8 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4586260 --stop-address=0x458670c artifacts/node/115/hl-node
```

Two clean builds replay result.py and compare the callee of 0x368cee7.
The node FDE at 0x12b1a0c covers 0x4586260..0x458670c and the probe
symbol covers 0x4cc80..0x4d12c. The [linked probe](decision.bin)
has 1,156/1,196 bytes equal raw and 1,156/1,156 equal outside ten
four-byte RELA fields. [Records](decision.json) include the addresses,
raw differences, symbol and slot checks, unwind bytes, reaching
definitions in target coordinates and the split calculations. The
80-byte FDE and 32-byte CIE match after the same link checks and
exclusions as the tracker. The 32-byte LSDA at 0x3413f0 matches in
full. The existing dependency registration
`node115-rust-vendor-w7-rust-alloc-4586260` already covers this address.
No new byte credit or gate change.

### Condition and bounds

On normal CFG edges, seven possible definitions of R12 reaching the
comparison all load 2^63. The code computes RCX = R12 + 1, compares
R14 to RCX at 0x368d073 and preserves the flags through three moves.
There are three reaching definitions of R14. At 0x368ce9e and
0x368cf29 it copies R12 directly. At 0x368ceec it reads the first
word of the clone returned to RSP+0x30. The Rust build identifies this
callee as VecDeque::clone and the word as capacity.

The callee loads length n at input +0x18. Its checks at 0x4586275
through 0x458628b test the five bits lost by shifting left five and
the sign of the shifted value. For a successful allocation of 32-byte
rows this bounds n by 2^58 − 1. The zero path stores zero, and the
nonzero path stores n at RSP+8. The reserve call at 0x4586343 could
change this word. The verifier propagates the coefficients of n,
original capacity c and adjusted head h through each split.

| Path | R12 at 0x4586324 | R13 at 0x4586324 | Sum |
| --- | ---: | ---: | ---: |
| Empty | 0 | 0 | 0 |
| One slice | 0 | n | n |
| Wrapped | n − c + h | c − h | n |

Consequently the unsigned comparison against R14 takes the branch
at 0x458632b to 0x45863cb even at equality. The walk from there
checks 173 instruction sites including the join at 0x458660b. The
saved capacity and output pointer survive. At 0x4586613..0x4586620
a 16-byte transfer returns the first word. Neither 2^63 nor an n
in the allowed interval equals 2^63 + 1. The tracker overwrites RCX,
RDX, XMM0 and XMM1 at 0x368d06e, 0x368d099, 0x368d0a5 and 0x368d0b4.

The calculation assumes valid nonaliasing storage, ordinary nonvolatile
memory, callee preservation of R12 and R14, and normal successful
returns. It excludes panic, allocation failure and exception edges.
It does not model heap contents, prove allocator behavior or establish
the types of stripped target helpers. [Controls](decision.log)
reject mutations at all 1,196 clone bytes, ten relocation omissions,
changes to the size shift, slice arithmetic, reserve condition and
output load, and ten changes to the tracker's definitions and branch.
Next isolate how the first map temporary's lifetime affects the
position of the digest copy in the inlined add_one result.

## Deposit specialization at 0x368d380

On c3d0d64704, [signers.py](signers.py) compares the deposit vote
tracker in the same two ThinLTO builds as the finalized tracker above.
The call at 0x3f0e6a2 lies in the
[deposit decision wrapper](../RE-011-i3917-bridge-deposit-decision/)
at 0x3f0e670. The tracker FDE covers 0x368d380..0x368e2dd
(3,933 bytes). The [Rust symbol](signers.bin) at 0x7e8e0 is
3,824 bytes. The earlier default build was 3,823 bytes. These
are failed comparisons. No aligned byte score or registration.

Run at the repository root under the tool versions above.

```sh
p=research/work-items/RE-010-i3917-bridge-finalized-flow
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3 python3 -B "$p/signers.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x368d380 --stop-address=0x368d55c artifacts/node/115/hl-node
```

[Full records](signers.json) preserve the 37 references, branches,
exception sites, raw staging bytes and byte origins for each of the
four presence combinations. The ordered comparison from compare.py
checks 99 branches and 30 protected calls. The call families and
repeated destinations agree under the recorded constraints. Seven
distinct direct callees have different extents, including quorum
0x3687710 (654 versus 560) and both insertions, 0x3ce23d0 (998
versus 1,109) and 0x3cdf6b0 (996 versus 1,122). The Location at
0x6468b38 still differs from the Rust probe's own file and line.
Other helper bytes, indirect callees and vtables remain open.

### Inputs to the signer loop

At 0x368d3bb and 0x368d3bf the node reads bytes at R8 and R8+33.
In the Rust probe these are Option tags. For each set tag the checker
labels every loaded byte by its input offset. The first value uses
offsets 1 through 32. The second uses 34 through 53. Neither stage
reads through the absent input. With the stack relative to RSP after
the prologue, the decoded transfers give the following layout.

| Value | Node | Probe |
| --- | --- | --- |
| First temporary when present | +0x20 then +0xf0 | +0x40 |
| Second temporary when present | +0x20 | +0xd0 |
| First staging slot | +0x290 | +0x2a0 |
| Second staging slot | +0x200 | +0x200 |
| First tag, present / absent | SIL, 0 / 2 | SIL, 0 / 2 |
| Second tag, present / absent | +7, 1 / 2 | +15, 1 / 2 |

When only the first signer is present, the target also copies its
first 20 bytes into the second staging slot. The probe copies bytes
of unknown origin there. Both set the second tag to 2. When both
are present the saved first value survives reuse of the temporary.
The byte analysis stops after the tag store at 0x368d462 and probe
offset 0xce. It establishes agreement of active bytes and tags.
It does not establish how the loop treats all inactive bytes.

[Replay](signers.log) rejects 99 branch changes, 37 wrong bindings,
37 missing references, 30 changed landing edges and ten changes to
input offsets, presence branches and second-value addressing. The
inputs here are the two valid Option encodings. No meaning is
assigned to other discriminants. Next trace the first 20 bytes and
the remaining 12 bytes through the split copy at 0x368d55f and
0x368d916 and compare the two insertion operands.

### Which signer bytes reach insertion?

On dde745ba14, run the signers.py command above, then the following.

```sh
p=research/work-items/RE-010-i3917-bridge-finalized-flow
python3 -B "$p/keys.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x368d4f1 --stop-address=0x368ddbf artifacts/node/115/hl-node
```

[keys.py](keys.py) continues the staging analysis over ordinary branches
of the node and the original 3,824-byte build. [Decoded spans and cases](keys.json)
use ELF VAs for instruction listings and function-relative offsets for
calls and bit flips. Each in+N labels an input byte relative to entry R8.

At 0x368d916 the first arm copies 20 bytes to RSP+0xd0 and 12 to
RSP+0x1c0. The second arm updates only the first 20. At 0x368d55f
the node writes the tag at RSP+0x24f, then reassembles 32 bytes at
RSP+0x250. The count call at 0x368dc27 receives a pointer to the tag
at [RDI+0x48]. The Rust probe uses a contiguous temporary and two
16-byte moves. Both have the following possible insertions, conditional
on the intervening checks. Map offsets are relative to the result of
the inner or_default call at 0x368dd1b or its probe counterpart.

| Tag | Input bytes inclusive | Map offset in RDI | Node call → function | Node RSI relative to RSP | Probe call | Probe RSI relative to RSP |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | 1..32 | 0 | 0x368ddba → 0x3cdf6b0 | +0x3b0 | 0x7f2a7 | +0x3a0 |
| 1 | 34..53 | 32 | 0x368dd7b → 0x3ce23d0 | +0x2d0 | 0x7f265 | +0x280 |

With both signers the second tally payload retains the first signer's
input bytes 21..32 after its own 20 bytes. With only the second signer
the trailing origins are unknown. The second insertion copies only
its active 20 bytes in both cases. With only the first signer the
inactive second slot never yields a second insertion. With neither
present the exhausted edge at 0x368d556 leads directly to 0x368e0f6.

The checker tracks known bytes and pointers, discards conflicting values
at joins, and follows both successors of unknown comparisons. It resumes
from the merged state at 0x368d4f1 (probe offset 0x151) after each
iteration, including branches that skip insertion. It cuts the two
unwrap failure paths and excludes unwind. It assumes the observed SysV
register preservation, no callee clobber of live local signer slots and
no alias from external record writes into these slots. It checks call
arguments only. Whether a voter passes membership and how callees use
the buffer are separate questions. [Replay](keys.log) rejects 27 flips
of displacements and tag tests across the two bodies.

### Equal-length negative control for deposit

The same signers.py command also rebuilds a [second candidate](variant.bin)
twice. It uses the temporary reuse and ManuallyDrop iterator form from
[the two-kind probe](../RE-010-node115-signature-tracker-pair-add/)
for these payloads without drop glue, and LLVM -memssa-check-limit=8.
The candidate retains the same ordered branches, call families and
landing relationships. Its complete symbol at 0x7c6e0 has the node's
3,933-byte length but 779 instructions against 787. Only 1,443 raw bytes
agree. [Reference pairs and raw differences](variant.json) show 18 of
37 displacements at different offsets. The LSDA differs. No common
mask is applied. This alternative earns no credit. Next test moving
the enum construction into the iterator's second arm while preserving
the shared temporary and the observed 20-byte write.

## Missing epoch in the five tracker instances

The first call in the finalized tracker reached an 842-byte FDE but
the original tracker probe supplied a 392-byte destructor. On base
d5b0cb6e8f, [cleanup.py](cleanup.py) combines the tracker with the
[error layout model](../RE-005-node115-error-drop-glue/) and its
jemalloc dependency in the same linked image. This tests whether the
drop of a Result containing a reference or this error reproduces the
target, including the calls from the other four tracker instances.
The scope and SHA-256 at the top of this packet apply throughout.

From the repository root with the versions above and the locked
dependencies cached, run

```sh
p=research/work-items/RE-010-i3917-bridge-finalized-flow
python3 -B "$p/cleanup.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x368c690 --stop-address=0x368c6a1 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x36dae30 --stop-address=0x36db17a artifacts/node/115/hl-node
```

Add `--write` to regenerate [records](cleanup.json) and the concatenated
[linked bodies](cleanup.bin). The script uses the existing error
candidate manifest and lock, builds the tracker base rlib with embedded
bitcode and passes it via --extern to a scratch binary target. The
iterator has no inline hint. The release build uses ThinLTO, 16 codegen
units, overflow checks, optimization level 3, retained ELF relocations
and -memssa-check-limit=40. Neither executable is run.

### Observations

All five node call sites have a word store of 155, followed by the
address of that slot in RDI, followed by a direct call to 0x36dae30.
The five probe calls all reach a single drop_in_place for
Result<&EpochSet, Failure>. Stack offsets are relative to RSP at call.
Sizes cover the whole caller, whose body is used only for selection.

| Node start | Node call | Node / probe sizes | Node / probe slots |
| --- | --- | ---: | --- |
| 0x368acd0 | 0x368addc | 3316 / 3289 | +0x10 / +0x10 |
| 0x368b9d0 | 0x368babc | 3035 / 3035 | +0x40 / +0x40 |
| 0x368c5b0 | 0x368c69c | 3529 / 3545 | +0x30 / +0x30 |
| 0x368d380 | 0x368d4ec | 3933 / 3828 | +0x20 / +0x30 |
| 0x368e2e0 | 0x368e3cc | 3020 / 3062 | +0x40 / +0x20 |

The unsigned word at RDI is at most 239 on the low arm. Subtracting
61 then testing unsigned against 155 selects table 0x79b9c0 for tags
61 through 216. Tags 60 and 217 go directly to the return block.
Entries 0, 1 and 155 go to 0x36daef5, 0x36daf09 and 0x36dafba.
Tag 155 uses index 94 and reaches 0x36dafea, which pops RBX, R14
and R15 and returns. No payload read or nested call on this path.

| Complete node FDE range | Inferred role | Raw equal | Equal outside RELA | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x36dae30..0x36db17a | Result cleanup | 790/842 | 778/778 | 16 |
| 0x36db3e0..0x36db4ae | std::io::Error cleanup | 186/206 | 186/186 | 5 |
| 0x36dfe60..0x36dff42 | Nested T cleanup | 210/226 | 210/210 | 4 |

Only the listed four-byte linked .rela.text fields are excluded.
The three direct I/O edges and two nested T edges are bound to the
compared symbols. All 225 signed relative entries in the four tables
at 0x79b9c0, 0x79bc30, 0x79bd28 and 0x79bc98 agree by instruction
offset with the linked .rela.rodata destinations. The deallocator
slot 0x64df4a0 points to 0x635de30 and corresponds to _rjem_sdallocx.
The PLT jumps resolve to _Unwind_Resume. All three exception tables
agree in full (40, 16 and 20 bytes). FDEs and CIEs agree after checking
the four-byte links at FDE offsets 4, 8 and 17 and CIE offset 19.

[Offline replay](cleanup.log) checks two builds, flips every text byte
and table entry separately and tests omissions, truncation, metadata,
tag and pointer corruption. The model names and payloads are hypotheses.
This does not establish the original enum definitions, indirect vtable
targets, allocator body, personality implementation or whole tracker
identity. The registry already covers all three helpers. No new window
or gate change. Next isolate the 16-byte caller growth at 0x368c5b0
by varying only the error layout while retaining the linked allocator.

### Three tracker bodies, two insertions and three cleanup functions

[The second build](integrated.py) starts with the same composition, replaces
the undropped variant-zero filler `[u64; 11]` with `[u128; 6]` and
uses the compiler's default MemorySSA budget. It also incorporates
the [Foundation entry code](../RE-001-node115-l1map-payload-inserts/entry.rs)
from 3d318800f4 into the tracker base rlib. The occupied arm uses
row_mut and the vacant arm holds ring and tree results separately.
The combined experiment does not isolate one cause of the differences.
Run from the same directory.

```sh
p=research/work-items/RE-010-i3917-bridge-finalized-flow
python3 -B "$p/integrated.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two fresh builds reproduce the three cleanup bodies, two insertions and
three complete tracker functions in one linked image. The first three records in
[integrated.json](integrated.json) and [integrated.bin](integrated.bin)
are the cleanup functions above. The next three are the callers below.
The final two are the insertion symbols in the same image.
The `--write` option regenerates these files. See [replay](integrated.log).

| Node tracker | Raw equal | Equal outside RELA | Fields |
| --- | ---: | ---: | ---: |
| 0x368acd0 | 3179/3316 | 3172/3172 | 36 |
| 0x368b9d0 | 2917/3035 | 2911/2911 | 31 |
| 0x368e2e0 | 2903/3020 | 2896/2896 | 31 |

The checker validates the 98 caller fields against the
[earlier tracker assignments](../RE-011-i3917-bridge-signature-trackers/)
and the current linked .rela.text entries. Each of the three calls
to 0x36dae30 reaches the same compared 842-byte symbol. The linked
allocator uses _rjem_sdallocx. The error location at 0x6468b38 names
l1/src/raw_signature_tracker.rs:231:9 while the probe names
src/main.rs:300:14. At 0x36d18e0 the linked symbol names destruction
of Votes with a unit value, where the prior build named a tuple of
Votes and unit. This change in symbol selection is recorded explicitly.
The remaining name adjustments account for the Rust crate name and
mangling length. All three 68-byte LSDAs agree and the same FDE and
CIE checks apply. No code masking beyond the actual four-byte fields.

### Joint insertion comparison

| Node start | Raw equal | Equal outside RELA | Fields |
| --- | ---: | ---: | ---: |
| 0x3cdf6b0 | 954/996 | 952/952 | 11 |
| 0x3ce23d0 | 956/998 | 954/954 | 11 |

The two calls at 0x368c0fe and 0x368c187 in the matched caller
0x368b9d0 reach 0x3cdf6b0. Both calls at 0x368ce2a and 0x368ced5
reach the same insertion. The two calls at 0x368dd7b and 0x368ddba
reach 0x3ce23d0 and 0x3cdf6b0 respectively. The linked probe shares
the same destinations in this order. Each insertion has matching
frame and exception information, including the 24-byte LSDA. The
bounds text agrees. The Location changes from base/src/l1_map/entry.rs
at 64:17 to base.rs at 163:17. The direct calls are constrained by
symbol family, and memcmp, expect_failed and _Unwind_Resume by slot
or import. Some direct callee extents still differ, including the
938-byte dying_next at 0x3911120 against 958 in this build.

Of the five callers, 0x368c5b0 is still 3528 against 3529 bytes, and
0x368d380 is 3823 against 3933. Their call sites are checked but they
receive no aligned comparison. The other three and the five helpers
are eight previously measured extents. The insertion at 0x3cdf6b0
was independently matched by [Foundation](../RE-001-node115-l1map-identifier-inserts/)
in ceb3d3f1fb. This build establishes joint code generation without
claiming additional windows, original error payload types, full callee
identity, data placement or whole-component identity. Next isolate
the digest copy at 0x368cd9a with the larger layout and the default
MemorySSA budget.
