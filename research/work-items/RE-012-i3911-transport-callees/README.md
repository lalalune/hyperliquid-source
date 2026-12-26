# RE-012 #3911: which functions the rebuilt transport functions call, and whether #115 calls the same

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.
- Change types: non-ui.

## Question

A registered body can equal #115 in every byte although its source calls another function: the call is a relocation field, and its destination may be
read from #115. The independent review of transport found that the [identity closure](../RE-012-i3911-transport-identity-closure/README.md) counts data operands
that lead to a stand-in, but not direct calls. For each operand of the 238 counted functions that leads to code: which function does the
build call there, does it have the code of the function of #115, and if not, why not?

## Result

**In the source as built here, 3,065 of 3,066 code operands lead to the function of #115, to an openly named stand-in for it, or to its import. One contradiction is left.
Four functions had a wrong source; three of them have a corrected one now, and their rows are changed.**

| Class | Operands |
| --- | ---: |
| same code as the function of #115 | 1,874 (16 of them in another build of the same function) |
| import with the same name | 343 |
| same function, other code: jemalloc entries | 320 |
| same function, other code: library instance | 250 |
| same function, other code: first-party | 114 |
| stand-in: short placeholder body | 58 |
| stand-in: another type argument | 75 |
| stand-in: another function in its place | 20 |
| stand-in: only declared | 11 |
| contradiction | 1 |
| unknown | 0 |
| **all** | **3,066** |

- Code pointers in data that these functions use: 238; 201 same code, 34 same function, 3 stand-ins.
- The operands lead to 660 functions of #115 (pointers included). A transport build gives 490 of them with the code of #115, `bindings.tsv` names a build for 15 more, and 155 have none
  (jemalloc entries among them). Of the 164 operands to stand-ins, 57 have a destination that some build does give.
- 70 of the 238 functions call at least one stand-in.
- 209 functions were compiled again. 25 are taken from `bindings.tsv` (220 operands), and four report writers are named by a build that gives them with another size
  (44 operands, [near.tsv](near.tsv)).
- The review counted 93, 378 and 45 operands in 46 windows. This table covers all 238.

## Contradictions

| Function | Operand | #115 calls | the registered source calls | State |
| --- | --- | --- | --- | --- |
| 0x5a2ead0 | +118, +335 | 0x4e392f0, goes to `anyhow::ErrorImpl::debug` | `Debug` of a made-up `MediumErr` | corrected |
| 0x5a2ead0 | +225, +441 | 0x50d8c60, goes to `Display` of `SocketAddrV4` or `SocketAddrV6` | `Debug` of a made-up `OkNiche` | corrected |
| 0x4770c90 | +527 | 0x4780430, the timed run of `base/src/bucket_guard.rs`: it records into the shared observer map | `net_utils::rw_lock::minute::reset::Reset::apply`, which adds to a map of its own | corrected |
| 0x47744e0 | +341 | 0x4776230, `Serializer::collect_seq`: an array of pairs | `Serializer::collect_map`: a JSON object | corrected |
| 0x2d4e520 | +358 | 0x25ec850, the JSON line for registering a request | the JSON line of the LZ4 totals (it is registered as a copy of 0x476f710) | **open** |

- 0x5a2ead0 formats `Result<SocketAddr, anyhow::Error>`. [result-debug](result-debug/src/main.rs) has that type. The two inner `Debug` functions stay calls, as in #115, only if they lie in other
  codegen units; `fill` makes the units large enough for that.
- 0x4770c90: [minute-counter](minute-counter/src/counter.rs) hands its decision to `bucket_guard/timed.rs`, unchanged. `src/net-utils/src/rw_lock/minute.rs` still has the wrong reset; this packet does not change it.
- 0x47744e0: the array form is in `src/net-utils/src/rw_lock/report.rs` and in [writer-drain/unified](../RE-012-i3911-writer-drain/unified/README.md). The registered body came from an older copy.
- 0x2d4e520: its record type is not reconstructed here. It is the work of another task.
- 0x2772da0 (component abci) is the body that 0x5a2ead0 was copied from, and has the same made-up types in
  [its packet](../RE-009-node115-storage-abci-debug-byte-matches/README.md). Not changed here.

## Method

1. `rebuild/build.py` compiles the harnesses of the transport packets again, offline, rustc 1.95.0, and keeps their objects. A second attempt with
   `rebuild/cross/` does without a C compiler and a linker: nothing linked is needed and nothing built is run.
2. `rebuild/compare.py` finds in the objects each function whose code is that of a counted function, follows each of its operands to the compiled callee, and
   compares that callee with the function of #115 at the destination: size, and every byte outside the relocation fields. Fields that the linker may
   relax are compared with the forms that the x86-64 psABI allows. Code pointers in data that a function uses, to any depth, are treated the same way.
3. `rebuild/tables.py` takes one compiled instance for each function, the one with most operands to equal code. For functions that were not compiled again it takes
   name and proof from `bindings.tsv` of [compiled-operands](../RE-012-i3911-transport-compiled-operands/README.md); their build has a star. [rebuild/near.py](rebuild/near.py) names
   the callees of four report writers from a build that gives 518 and 615 bytes instead of 521 and 621; the operands are paired in order. Their build has a tilde.
4. `rebuild/judge.py` holds the class of every callee with other code. These classes are decisions, made by reading the compiled name, the registered label,
   and the texts and callees of the function of #115. Each pair has its reason in `pairs.tsv`.

| Class | Meaning |
| --- | --- |
| same code | the callee, or the callee of another build of the same function, has the code of #115 at the destination |
| import | the same name as the import of #115 |
| same function, `allocator` | an entry point of jemalloc; the object only names it and #115 has that entry there |
| same function, `library` or `first-party` | name and label agree; the code differs through other codegen units, inlining or another instance |
| stand-in, `short body`, `declared` or `other name` | the build has a placeholder there |
| stand-in, `type` | the source is generic and the build uses another type argument than #115 |
| contradiction | the source calls a function that does something else than the one #115 calls |
| unknown | no build of the function, so no compiled name |

## Files

| File | Content |
| --- | --- |
| [callees.tsv](callees.tsv) | one row per operand or code pointer: destination, build, compiled callee, its size and digest, class; `also` names another build with equal code |
| [pairs.tsv](pairs.tsv) | the reason for each pair of destination and compiled name |
| [contradictions.tsv](contradictions.tsv) | each contradiction of any build, with both names, and the build that corrects it |
| [destinations.tsv](destinations.tsv) | each destination, and a transport build that gives its code, if there is one |
| [bodies.tsv](bodies.tsv), [callers.tsv](callers.tsv) | digests of the compiled callees and callers with their relocation fields set to zero |
| [functions.tsv](functions.tsv) | the 238 functions as counted on 2026-12-25 |
| [fixed.py](fixed.py), compiled.json, comparison.json, placed.bin | the corrected bodies |

## What this shows and what not

- `--check` decodes all operands of the 238 functions in #115 and demands one row for each. It computes the digest of each function of #115 again
  and demands that a row says "same code" exactly when the digests agree.
- It does not check rows with a star or a tilde against a body, only against `bindings.tsv` or `near.tsv`, and it does not check the reasons. The digests come from builds; to
  check them, run `rebuild/`; `callers.tsv` names the harness of each function.
- Equal code does not prove the same function. #115 has some functions more than once, and short functions of different types can have the same code.
  What equal callees call in their turn was compared to a depth of five for the first 33 builds; no contradiction appeared there. That comparison is not part of `--check`.
- A stand-in does not make a source wrong, but it leaves open whether the caller with the real callee would still compile to these bytes.

## Proof of change

Three rows of the registry point to [placed.bin](placed.bin) now. Id, owner and extent are unchanged, the old row stands in `prior_candidate`, and no raw-equal byte is gained or lost.
`RE-012-i3911-a-delay/MANIFEST.sha256` also lists the digest of its registry file; that line follows the change.

| | 0x5a2ead0 | 0x4770c90 | 0x47744e0 |
| --- | ---: | ---: | ---: |
| bytes | 517 | 675 | 791 |
| raw-equal before the fields are filled | 463 | 612 | 743 |
| relocation fields | 14 | 16 | 14 |
| content or callee equal to #115 | 14 | 10 | 9 |
| only the name is known (jemalloc) | 0 | 0 | 5 |
| same function, other code | 0 | 4 | 0 |
| Location with another folder, same file, line and column | 0 | 1 | 0 |
| thread-local offset, taken from #115 | 0 | 1 | 0 |
| unwind record | equal | equal but for padding | equal |

All bytes outside the fields come out of rustc. **The fields are filled with the destinations read from #115** (the owner's decision of 2026-12-17); what each compiled operand
refers to is compared apart from that.

Test results: [offline.log](offline.log).

## Reproduce

```sh
P=research/work-items/RE-012-i3911-transport-callees
python3 -B $P/callees.py --check       # tables against #115
python3 -B $P/callees.py --self-test   # 15 corrupted tables
python3 -B $P/fixed.py --check         # corrected bodies against #115
python3 -B $P/fixed.py --self-test
python3 -m unittest tests.test_transport_callees_3911_115
# from the sources; needs rustup with 1.95.0 and about 600 MB of disk for each build
CARGO_TARGET_DIR=T python3 -B $P/rebuild/build.py WORK NAME...
python3 -B $P/rebuild/compare.py WORK NAME... && python3 -B $P/rebuild/near.py WORK && python3 -B $P/rebuild/tables.py WORK
```
