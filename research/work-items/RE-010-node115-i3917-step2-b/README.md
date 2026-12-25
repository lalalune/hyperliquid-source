# RE-010 · #3917 · Epoch pruning and paired voter-map cleanup

Component `bridge`, lalalune/hyperliquid-source issue #3917. Linux x86-64
node #115 only, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original source and reference base `4bd2781f0f5c0b39d2a719a14629b924f7257042`.

**The 530-byte deque destructor now compiles to the target's 262 bytes.**
In one typed build, seven direct callees of `0x368a570` match all 2,893
bytes after placement. A separate copy called on split failure matches
309 more. The parent itself remains open at 1,885 Rust bytes versus 1,884.
There are eight existing windows, seven distinct unplaced bodies and
zero new windows. No registry, acceptance or ownership change.

## Evidence

Change types: non-ui

Proof of change: [Epoch prune](../RE-010-i3917-bridge-epoch-prune/) used
two optional boxes in the first 32 bytes of each group. The
[earlier interpreter](../RE-011-node115-i3917-b/) found nested voter
maps on the tree path. [rounds.rs](rounds.rs) gives the first map a
32-byte key and 72-byte value while retaining the uninhabited key of
the second map. The two fresh builds each compile both representations.
Only the typed version gives the 262-byte deque drop in this comparison.
Its first normal path and both cleanup loops call the same row destructor.

Test results: [validation.log](validation.log) records both serial builds,
three Rust tests per build, the comparisons and negative controls.
[records.json](records.json) retains the negative compiler body, both
parent streams, individual objects' hashes, linked code, RELA fields,
raw differences, frame records and target data references. The live
check at `636f5ad4768ce4760ec783a4c3c56e9799c9eb8f` examined inline
windows and all 1,257 declared shards. All eight selected rows retained
the original IDs and sources. The bridge table grew from 338 first-party
windows and 367,529 bytes to 349 and 373,819. There was no overlap with
the parent. The other proposed lead `0x368acd0` already has a 3,316-byte
`l1-shared` comparison. The [pair A](../RE-010-node115-i3917-pair-a/)
deposit removal and [pair B](../RE-010-node115-i3917-pair-b/) withdrawal
unwind records cover separate paths. The seed catalogue contains no
inferred addresses.

Runtime logs: The log above covers offline compiler and test execution.
Only the authored test harness runs. The capture, shared link, allocator
support and release probes are never executed. No live PR access.
The coordinator runs the repository-wide checks.

## Results

ELF virtual addresses are half-open. Subtract 0x1000 for these target
`.text` file offsets. Each range uses the decoded FDE and the complete
Rust symbol. Raw is the fresh object before placement. Base is the
previous registered source, which may already include some placements.
The last column compares every byte without masks.

| Target range | Linked VA | Raw | Base | RELA | Placed |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x458c2b0..0x458c3b6 | 0x4f20 | 226 | 242 | 9 | 262/262 |
| 0x393f900..0x393fa48 | 0x46c0 | 293 | 324 | 9 | 328/328 |
| 0x4532250..0x4532364 | 0x4a30 | 249 | 272 | 7 | 276/276 |
| 0x36d8df0..0x36d8f25 | 0x53a0 | 281 | 281 | 8 | 309/309 |
| 0x36d44f0..0x36d45b8 | 0x5190 | 182 | 194 | 5 | 200/200 |
| 0x36d9080..0x36d9172 | 0x54e0 | 214 | 230 | 8 | 242/242 |
| 0x3cecbf0..0x3ced0ec | 0x7700 | 1,201 | 1,253 | 20 | 1,276/1,276 |
| 0x3d03da0..0x3d03ed5 | 0x7500 | 280 | 280 | 8 | 309/309 |
| **Total** | | **2,926** | **3,076** | **74** | **3,202/3,202** |

[raw.bin](raw.bin) and [placed.bin](placed.bin) concatenate compiler
bodies in table order. The fixed comparison covers 2,906/2,906 bytes.
All eight require relocation. The difference from the base is 126 bytes
in 35 fields, 39 bytes in three existing first-party bridge rows and
87 in five dependency rows. [replacements.json](replacements.json)
proposes substitutions by existing ID only. Preserve prior evidence on
integration. [baseline.json](baseline.json) projects selected fields
from the original shards. Replay checks those source excerpts by hash
independently of later registry edits. The four supporting comparisons
at 0x4533b50, 0x4550fd0, 0x38f6030 and 0x4531830 earn no credit.

## Control and data flow

The call at 0x44d8105 enters 0x368a570..0x368accc. Its split at
0x368a5ad keeps keys at or above the cutoff. The two calls at 0x368a985
and 0x368aae0 reach 0x458c2b0. The earlier [wave 7](../RE-011-i3917-bridge-fde-wave7/)
split and four of its cleanup paths constrain the call assignments.
[verify.py](verify.py) follows the parent calls by order, checks their
opcodes and observed destinations, and requires repeated callee bindings
to agree in a separate GNU shared link. The target addresses are layout
inputs. Original link order is unknown.

* At 0x458c31d the first deque slice calls 0x452ef20. Its pad at 0x458c37c
  drops the remaining first slice before 0x458c39d calls the second-slice
  guard 0x4533b50. The call at 0x458c33d instead lands at 0x458c356 to
  finish just the second slice. The guard's two row calls bind the
  same symbol independently. The 64-byte stride and the 104 and 72
  multipliers at 0x452ef7b and 0x452f01d..0x452f021 support the layout.
* On unwind, 0x368ac53 drops one entry. At 0x368ac86 the iterator cleanup
  reaches 0x36d9080, whose 0x36d90d4 **tail jump** selects 0x393f900.
  The ring route instead reaches 0x4532250. The latter's cleanup at
  0x453234c calls the single-pair drop 0x4531830.
* 0x368acb9 reaches 0x36d8df0. The split cleanup at 0x3ced0d9 reaches
  0x3d03da0. The local Rust symbols and unplaced bodies coincide.
  The caller objects distinguish CGU 03 from CGU 07, and the separate
  link retains two addresses. Redirecting the split to the first copy
  fails even though both copies ultimately reach the same helpers.
* The preceding split FDE at 0x3cec4e0 supplies three disjoint LEAs
  at 0x3cec6fe, 0x3cec705 and 0x3cecb65. They select the bounds text at
  0x7bc540 and Locations at 0x6478190 and 0x646eba8. The shared-link
  data agree on the literal, file paths and coordinates of vec_deque/mod.rs
  line 2539 column 9 and btree/map.rs line 1569 column 44. File pointers
  resolve through RELATIVE entries. These strings occur in multiple copies.

The 43 PLT32, 28 GOTPCREL and three PC32 fields each have width four
and addend −4. Placement writes destination − 4 − field VA into zero
compiler placeholders. GOT entries resolve through the dynamic relocations
and the unwind import uses its PLT index. Only those fields are excluded
from the fixed-byte diagnostic. The verifier also uses the repository
byte comparator. All 43 call-site ranges and 308 LSDA bytes agree.
For the split function the compiler's frame program has four extra
terminal zero bytes after resolving the LSDA reference. The other seven
programs agree. No full exception metadata placement claim.

## Reproduce

At repository root on Linux x86-64 with Rust 1.95.0 (59807616e, LLVM
22.1.2), GNU ld 2.47, Python 3.14.10, Capstone 5.0.7, pyelftools 0.33
and taskset. [build.sh](build.sh) uses the wave 7 map and pruning harness
and the [allocator declarations](../RE-010-i3917-bridge-rebuild-word-collector/allocator.rs)
directly with rustc. No Cargo build or fetched dependencies. The exact
flags include optimization level 3, overflow checks, ThinLTO, 16 codegen
units on one CPU and LLVM inlinehint-threshold 500. This threshold models
compiler context. Default inlining with the nested map emitted a 1,895-byte
parent locally. The probes and tests use separate allocator configurations.
Scratch is private to work/i3917-step2-b.

~~~sh
p=research/work-items/RE-010-node115-i3917-step2-b
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --edition 2024 --check "$p/rounds.rs"
bash "$p/build.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Rust tests cover repeated equal and maximum cutoffs, 32 to 31 retained
rows, wrapped storage, surviving nested values and single panics at each
position in a wrapped 64-byte-row deque. The panic test is a synthetic
storage control. It does not imply a unit-key map admits multiple keys.
The verifier rejects 3,202 single-byte flips, all 74 omissions, destination
shifts and addend changes, both extent edits per window, shifted starts
and the same-name map substitution.

## Remaining gaps

The 1,885-byte parent is unchanged between the two selected configurations.
Its iterator register choices and the two stack reloads remain unresolved.
No parent score, complete bridge denominator, original type names, allocator
identity, vtable or whole-ELF result. Equal calls do not prove transitive
callees. For instance, the Rust bodies for 0x452ef20, 0x393a980 and
0x3537310 have 154, 273 and 2,903 bytes versus 362, 1,920 and 2,246.
Next isolate the pointer reuse across both 0x4532250 calls on the
normal and unwind paths while preserving these typed cleanup bindings.
