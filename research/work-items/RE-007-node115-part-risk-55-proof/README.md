# RE-007 #3916 · Independent placement check for leverage update

Risk, part-risk-55. Tested source revision f7af0efa5b74dcab057d07570eaa72276c5af13e.
Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
All addresses are ELF VAs, ends exclusive. Static offline analysis only.

## Question and result

Can separate callers predict all 13 unresolved fields in the registered
0x44831a0..0x44834f3 Rust body, including which of 16 equivalent diagnostic
records is used? RE-007-node115-risk-leverage-update already qualified the
body and RE-007-risk-netting-update placed a modified joint build using
the compared references. This check uses the unchanged standalone workspace.
The only changes are this report, verifier, logs and packet manifest.

The raw object still agrees at 805/851 bytes. Before inspecting the target
body, verify.py derives the entry from the call at 0x4203847 and obtains
destinations from two disjoint FDEs. It predicts each little-endian disp32
as destination plus ELF addend minus field VA. For GOTPCREL the destination
is the slot. All 52 predicted bytes and 799 other object bytes agree.
No masks, target operands as inputs to prediction, object edits or link step.
This is placement evidence for the existing row, zero new registered bytes.

## Observations

* The caller tests ecx, skips the call for a nonzero equal value, and
  passes ebp via ecx on the call path. The sibling at 0x4483500 supplies
  three direct calls in map lookup, hash and table lookup order, two GOT
  slots and three distinct Location records. RELATIVE addends identify
  0x4524e40 and 0x1680cbf. Object PC32 references follow the Location's
  R_X86_64_64 string relocation. File names distinguish the roles.
* Both sibling notional reports reuse impl_ntl.rs line 26. Using this
  record for the leverage addition gives wrong bytes at +653 and +654.
  At 0x4475658 an add followed by jb reaches 0x447569d. The LEA at
  0x447569f supplies 0x648bd40 to the same report slot, followed by
  recomputation and conditional selection of all ones. This independent
  addition edge selects the mod.rs record. Among RELATIVE-backed records
  in .data.rel.ro with equal path contents, length, line and column,
  all 15 alternatives fail. The check also flips the first byte of each
  of 13 input fields separately after authentication and rejects each.
* offline.log contains raw hex, relocation predictions, disassembly,
  actual .eh_frame extents and helper comparisons. All 33 jumps in the
  242-instruction root land on decoded instruction starts. This checks
  branch boundaries only. It does not establish reachability or unwind
  program equivalence.

## Inferences and remaining limits

The symbol roles and sharing between these peers are hypotheses tested
against the held-out body. The l1 unit uses IndexMap 2.10.0, hashbrown
0.15.4 and equivalent 1.0.2 from the existing local patch set. Its qtys
operators report through a stand-in sink. The bin calls a harness anchor.
The Sz multiply and Ntl subtraction paths and coordinates agree. Addition
has line 77 versus 833 and the IndexMap path differs at equal coordinates.
No identity claim for those data objects or sink behavior.

The asset hash and table lookup have 4/371 and 32/244 raw differences,
all in their own relocation fields, left unresolved here. The outer
array-key get_mut is 794 versus 205 bytes. A next check would validate
the direct 20-byte hash model from the netting study in a connected caller.
No standalone linked identity, new ownership, runtime or gate claim.

## Replay from repository root

Use x86_64-unknown-linux-gnu rustc 1.95.0, Python 3.12.3, pyelftools
0.32 and Capstone 5.0.7. The verifier invokes cargo +1.95.0 rustc -j2
--release -q --locked --offline with a fresh target directory under work/
and -p leverage_update_l1 -- --emit=obj. The release profile uses opt-level
3, one codegen unit and checked overflow. tests.log includes versions,
the three Rust tests, four original Python tests and the baseline failure.
make doctor returned 0. make verify returned 2 before packet creation
on an unrelated digest mismatch for tools/node115_lu_bintableinit_caller_6sites.py.
Full suite and GitHub checks remain with integration.

```sh
p=research/work-items/RE-007-node115-part-risk-55-proof
mkdir -p work
make doctor
make verify
cargo +1.95.0 test -j2 --locked --offline --manifest-path src/node115-risk-leverage-update/Cargo.toml --workspace --release --target-dir work/55tests -- --test-threads=1
python3 -B -m unittest discover -s tests -p test_risk_leverage_update_115.py -v
python3 -B "$p/verify.py" >work/55replay
cmp "$p/offline.log" work/55replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
