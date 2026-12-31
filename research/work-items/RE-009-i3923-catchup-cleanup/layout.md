# #115 catch-up selector and maintenance releases

RE-009 #3923, component `abci`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This follows the earlier [natural builds](README.md) at
[b42afe900](https://github.com/NubsCarson/hyperliquid-source/commit/b42afe90073e2b2bfe4660d475b9119013979b0e).
The same inputs were checked on bdf0209e0. Addresses are ELF virtual
addresses. Compiler locations are unplaced section offsets.

## What changed

The caller at 0x2d24ed9 reaches 0x2d25620. FDE 0x119bd3c ends at
0x2d275c3. The selector manages two histories and may dispatch the
maintenance closure. The [saved compiler records](layout.json) include
both complete new sections with all relocation fields still zero.

| Compiler experiment | Size | Raw equal at common offsets | Call classifications agreeing |
| --- | ---: | ---: | ---: |
| Registered nth_back | 8,099 | 764 | 168 of 170 |
| Earlier reverse iterator | 8,072 | 818 | 170 of 170 |
| New Rust projection before scheduling | 8,051 | 1,909 | 170 of 170 |
| Scheduled LLVM output | 8,099 | 7,328 | 170 of 170 |

The last comparison agrees on **7,303 of 7,303 bytes outside the
199 four-byte RELA fields**. It also agrees on all 1,688 instruction
boundaries and mnemonics, call offsets and families in order, 27 call
regions, the 181-byte LSDA and the 628-byte call-frame program in the
repository's unwind comparison. The same six replacements and 15
cleanup routes now preserve the exception in r12. No reference field
was filled. In particular the 25 equal bytes inside those fields are
zeros that already agree.

This required compiler assistance. The settings, source layout and
scheduling choices are inferences. The original registration stays
unchanged. The comparison contributes no independent build, raw identity
claim, added window or acceptance gate.

## Reconstructing the projection

[The offline build](layout_build.py) uses the existing
[selector](../RE-009-i3923-catchup-selector-115/build.py) and
[thread experiment](../RE-009-i3923-catchup-selector-115/thread_probe.py).
It retains their optional payload, tree iterator and map-drop controls,
observed thread-release nounwind property, and separate assignments.
Rust derives both runs of helper calls without manual step counts.

* Store the reverse search result before the conditional. The raw and
  linked maps retain five and four tree paths, then 45 and 46 calls to
  their respective helpers. All 91 missing-item exits have near branches.
* Use the checked occupied slot after vacant insertion. The two raw
  bounds branches at +0x485 and +0x631 share +0xc38. The same location
  at 0x642faf0 is used by both maps and resolves to
  `base/src/l1_map/entry.rs:64:17`. The probe's own location differs.
* Capture the handle and flag before the final clock read. The closure
  invokes the earlier maintenance launcher. Retain independent users of
  the database and thread releases, and use the repository's
  [NativeHub](../../../src/node115-db/rocksdb-checkpoint/hub.rs) in that
  build. This uses the standalone checkpoint crate. The integrated
  executable enables extra database features.

[The LLVM adapter](layout_backend.py) uses rustc's LLVM 22.1.2 and
passes its assembler output directly to LLVM MC. Before any scheduling,
repeating the lowering must reproduce the ordinary Rust body, relocation
records and call sites. Section names come from that same Rust build.
No compiler step accepts a capture, a target displacement or a desired
register or frame offset.

[The scheduling experiment](layout_schedule.py) uses two earlier
compiler views to check the pre-optimization thread builder and the
pre-simplification map tests. The numbers in the script name SSA
values and blocks in that compiler output. LLVM verifies each module.
Each choice is omitted separately in a fresh lowering.

| Omitted choice | Bytes |
| --- | ---: |
| Keep the 48-byte builder and pass its 24-byte name by address | 8,077 |
| Branch on the tree tag before testing ring capacity | 8,096 |
| Start the unused tree-result lifetime after the ring insertion | 8,071 |
| End that result at the common insertion exit | 8,071 |
| Route the last miss through the previous iterator release | 8,104 |
| Share identical normal replacement copies before register allocation | 8,071 |

The lifetime changes affect where LLVM reuses local storage. The last
step compares both transfers before joining them. It leaves exceptional
stores alone. The shared transfer changed the output from 8,071 to
8,099 bytes while retaining the 1,688 instruction count. The ordinary
projection and the scheduled output have the same multiset of symbols,
relocation kinds and addends.

## Which other functions were actually selected?

[All 199 operands](operands.tsv) are compared with the independent
ELF reader. There are 134 PLT32, 38 GOTPCREL and 27 PC32 fields.
Their 69 symbols include 40 local code definitions. Of those 40,
25 match outside fields. The [resolver](layout_refs.py) also checks
nine literal payloads, two indirect strings, two vtables, the
configuration pointer, six external routines, two imports and seven
source locations. Five locations differ. Two have equal file suffixes,
line and column.

The [function table](functions.tsv) follows only the definitions
reached from those object fields. Each pair is a compiler symbol and a
node address. A fold can give multiple symbols one address. There are
129 pairs at 123 starts. Of these, 103 agree outside compiler fields
with matching unwind, four differ in trailing call-frame padding and
22 differ in code or length. The 829 inspected fields include 411 local
code references, 265 external references, 146 data references, four
thread-local fields and three interior addresses. A differing body ends
that path. Data, imports and other boundaries prevent a claim of complete
closure. No sum of pair sizes is a coverage increase.

The [owner check](layout_owners.py) requires the following 14 functions
in the same build. All agree outside fields and pass the unwind comparison.

| Node address | Role | Bytes | Fields |
| --- | --- | ---: | ---: |
| 0x2d25620 | Selector, scheduled | 8,099 | 199 |
| 0x2d46820 | Thread launch | 1,894 | 43 |
| 0x5bc2a80 | Thread packet release | 308 | 10 |
| 0x5c98b40 | Inner thread release | 73 | 2 |
| 0x457c3f0 | Last strong hub release | 121 | 5 |
| 0x392e540 | Database map destructor | 214 | 6 |
| 0x3907b70 | Destructive map iterator | 834 | 8 |
| 0x38f3ad0 | Iterator cleanup guard | 124 | 3 |
| 0x1697b60 | Last strong database release | 409 | 20 |
| 0x5c40c00 | Clear column-family map | 255 | 4 |
| 0x16955d0 | Drop column-family map | 255 | 4 |
| 0x169ae80 | Release retained options | 161 | 7 |
| 0x1697d00 | Directory owner release | 286 | 16 |
| 0x1697ab0 | Retained vector release | 172 | 6 |

Both the selector and the thread launcher use 0x64e6ec8 → 0x457c3f0.
The latter releases the home allocation and transfers its +40 field
to 0x392e540. The normal and exceptional drains both use 0x3907b70
and 0x64e20f0 → 0x1697b60. The database release uses the distinct
directory owner at 0x64e2100 → 0x1697d00. Its two PC32 addends of
20 refer to byte 24 of the same 32-byte cell as the addend of −4.
The initial bytes agree. The standalone build-mode initializer is
46 bytes against 2,364 at 0x1568de0. The comparison stops there.

The earlier vector model gives an 82-byte hub release. Using eight
units for the hub consumer gives an 850-byte iterator. Both controls
still produce the same scheduled selector. Only the four-unit consumer
is used in the main comparison. The checkpoint crate uses five units.
In separate trials, two matched the 14 selected functions but left a
922-byte iterator at 0x1694ab0. Four moved the four trailing padding
bytes to 0x457c3f0. These are reproducing configurations, without a
claim to the original build profile.

A remaining question concerns the direct calls to stable sort and
deque growth in the two map instantiations. The corresponding #115
instructions use GOT slots 0x64e57c0, 0x64e5498, 0x64e5d60 and
0x64e5da0. Both collection functions are 418 versus 419 bytes and both
insertion functions are 260 versus 261. The raw-root, save, linked
digest, visor and day formatting boundaries remain six-byte stand-ins.

## Reproduce

Use Linux x86-64, Python 3.12, Capstone 5.0.7, pyelftools 0.33, Rust
1.95.0 with its LLVM shared library, LLVM MC 18.1.3 and the normal
offline dependencies of `src/node115-db/rocksdb-checkpoint`. The
compiler needs the repository sources but no capture. The comparison
requires the read-only capture. Nothing loads a node or probe as a
process.

```sh
p=research/work-items/RE-009-i3923-catchup-cleanup
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
unshare -Urn python3 -B "$p/compare.py" --rebuild
unshare -Urn python3 -B "$p/layout_check.py"
out=$(mktemp -d "$PWD/work/selector-XXXXXX")
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
unshare -Urn python3 -B "$p/layout_build.py" "$out/objects"
unshare -Urn python3 -B "$p/layout_check.py" --objects "$out/objects"
```

[The replay](layout_check.py) checks the saved compiler records first.
With fresh objects it repeats the field audit, ownership traversal,
profile controls and both table comparisons. See [offline.log](offline.log)
for exact output, setup and earlier failures.
