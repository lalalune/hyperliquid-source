# RE-001 #11364 · Vote state cleanup and its two deque callees

Can a fresh source build explain the exception tables of all copies of
the 276-byte UniqueKeyState destructor and the deque drops they call?
Static Linux x86-64 node #115 only, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Build baseline bf0aa906413e5f939677e90712503e713629347f, comparison
45bdeafe4ff102700e1fd6186ba8396f6b380345 after main advanced.

## Observations

The catalogue already registers these code intervals. The MIT
RE-001-foundation-key-json census found 18 masked bodies and checked
the table at 0x1da58e0. The exact-copy packets classify the others.
Neither RE-002-node115-unwind-comparison/results.tsv nor
RE-002-i11364-build-variants/results.tsv has any of these 20 starts.
This supplement checks each against fresh post-ThinLTO objects, including
the two reachable deque specializations. candidates.tsv is for unwind
import only, with hex VAs and decimal lengths. No new code credit.

Of 285 complete 276-byte FDE ranges, 18 bind. All have the same five
call-site rows, including cleanup at +244 for the first call, +203 for
deque destruction and action 1 at +254 leading to +270. The PLT32 fields
at decimal +121 and +189 identify two groups by deque and iterator VA.

| Deque | Iterator | Parents | Parent whose first call agrees with deque first call |
|---|---|---:|---|
| 0x24fd190 | 0x247fd40 | 10 | 0x24afea0 |
| 0x585dd60 | 0x5253790 | 8 | 0x57dd370 |

Both 406-byte deque bodies bind and each has ten call-site rows.
All 1,456 FDE bytes compare with placement resolved. The shared reader
compares 804 LSDA bytes (18 × 37 + 2 × 69). Comparing each entire object
exception section against the linked interval to the next distinct LSDA
also matches all 864 bytes, including three trailing zeros per interval.
Those zeros receive no semantic credit. The header index check binds
each VA and FDE to its sorted position and gives no new header coverage.

## Evidence

From repository root on Linux x86-64 with Python 3.12.3, Cargo 1.95.0,
rustc 1.95.0 (59807616e), LLVM 22.1.2, run

```sh
bash research/work-items/RE-001-node115-i11364-b/replay.sh
```

The original run used the following commands with the same scripts.

```sh
d=research/work-items/RE-001-node115-i11364-b
mkdir work/b1
bash "$d/build.sh" work/b1
python3 -B "$d/compare.py" work/b1 >work/b1/offline.log
cmp "$d/offline.log" work/b1/offline.log
cmp "$d/candidates.tsv" work/b1/candidates.tsv
```

build.sh uses the repository MIT key-json staging recipe and locked
state-json-readers Rust workspace, release ThinLTO with overflow checks,
two jobs, offline. No probe or captured image runs. offline.log gives
object symbols, hashes, raw records, differing byte counts and all
PC-relative destinations (GOT references name slots). Only four-byte
PLT32 and GOTPCREL operands with addend -4 are masked, leaving 240 and
346 literal bytes per function respectively. The shared reader resolves
CIE, initial PC, LSDA and personality references, retaining range and
CFI padding. Neither raw FDE nor raw code equality is claimed.

A changed opcode and a truncated body fail for every hit. A changed
relocation operand survives the code mask. Reparsed object mutations
to range, CFI and call-site bytes fail comparison. A final-byte mutation
survives decoding and fails full-span equality in both units.
make doctor passed. make verify stopped at the preexisting packet digest
mismatch for tools/elf_index.py.

## Inference and limits

Shared destructor layout is consistent with distinct monomorphizations
or replicated helpers. The differing first-call destinations prevent
inferring a single absolute binding. Concrete types, helper equivalence,
iterator bodies, final placement and whole-section reconstruction remain
open. This checks the supplied lalalune issue against local main only.
No registry, milestone or gate change.

## Cross-checkout replay

Both unmodified transcripts are kept. The second is in the temporary
build directory printed by the build or under `work/i11364-b.*`.
The transcript comparison ignores only the crate disambiguator for
`alt_state_decode` in v0 symbol names and the object FDE's relative CIE
pointer at bytes 4 through 7. The parser must still resolve that pointer.
The CIE contents, unwind rules, LSDA, code, referents and complete
candidate TSV must agree. Target records are unchanged.
