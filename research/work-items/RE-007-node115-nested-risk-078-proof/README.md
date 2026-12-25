# RE-007 #3916 · When a reset notifies leverage on #115

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `35e1f98ed210f6f29a098700b47c42a10d8479a0`. MIT.
Only this directory changes. verify.py checks one previously unregistered
caller, offline.log records the replay, child.log extracts the existing
child tests, and MANIFEST.sha256 authenticates these files and this note.

## Finding for the coordinator

Candidate for further source reconstruction is [0x4201dd0,0x42020ec),
796 bytes, 183 instructions, FDE 0xe88e24. Neither windows nor extent
mismatches overlap it in the base byte catalogue. Seed list empty.
The existing RE-001-node115-loc-edge-42020da covers a diagnostic.
RE-007-node115-leverage-aggregate-source binds a different caller at
0x4203847. RE-007-node115-part-risk-06-proof covers placement of the child
including a direct call from 0x4476471. Here the same outer function takes
a separate indirect route through the reset at 0x4476ae3 (both calls on
the selected chain are direct rel32). No new matched bytes or gate credit.

## Observations

At 0x4476aa3 the outer frame copies 16+4 bytes through [rsp+0xe8] into
rsp+0x50 and copies [rsp+0x48] into rsp+0x68. R8 points at the result.
RSI comes from [rsp+0xf8]. At 0x4201de1 the callee saves these in R14
and RBX. The lookup at 0x4201dfb separates tag 1 from the default path.

* Tag 1 reaches 0x4201f3a via a 64-byte stride or a wrapped 72-byte
  stride plus 8. RSI gets row+0x10's old qword. R13D gets row+4.
* The other path calls 0x420adb0 with output rsp+0x38. It zeros the
  qword at rsp+0x48. The 0x3708e80 call can return a direct row or
  fall back to wrapped addressing. The 0x4546900 path passes the row
  after an eight-byte prefix. All three converge at 0x420207e, where
  R13D and ESI become zero independently of the returned row.
* A nonzero qword at row+0x10 triggers clearing that qword and 16
  bytes at +0x20. A zero first byte branches to the diagnostic block.
  Normal flow clears +8 and reads EBP from +4. No intervening store
  overlaps the earlier +4 read. At 0x4201f7f the size helper receives
  the saved asset, old size or zero, zero, first argument +0x20,
  original RCX and the tuple. Its 0x4207031 block calls 0x4483500
  only with nonnull tuple+0x18 and unequal sizes.
* After the hook the reset reloads the pointer from tuple+0x18.
  Null returns. Otherwise it copies the 20 bytes again, bypasses
  the comparison if R13D is zero and returns on nonzero equality.
  Thus an existing row with nonzero +4 suppresses leverage even
  when size changed. An inserted row with a map invokes leverage
  despite its zero-to-zero size transition. Existing +4 equal to
  zero is a structural case only. Validity of such a row is unknown.
* At 0x4201fbb RDI is the reloaded pointer, RSI points at the copy,
  RDX is the saved asset and ECX is the row word. The child forwards
  RDI/RSI to 0x4717860. The singleton path checks the asset at bucket
  +0x40 and separately compares bucket +0x30 against the requested
  word. Dispatch alone therefore does not establish an aggregate write.

## Interpretation and limits

Reset, user, size, asset, map and leverage are inferred names from
the two consumer ABIs and the existing Rust. The exact child manifest
src/node115-risk-leverage-update/l1/Cargo.toml uses indexmap 2.10.0
and leverage_update_sink. update_leverage models the consumer.
other_get, sib_entry, sib_raw and the bin harness shape code generation.
The reporting sink is a stand-in. The existing RE-007-node115-risk-leverage-update
object comparison yields 805/851 raw equal, 46 differences in 52 bytes
of recorded relocation fields, none elsewhere. No placement or new Rust
build comparison is claimed here.

The replay reads actual CIE encodings and FDE extents using the index
as locator, decodes four bodies, validates reset branch targets and
enumerates return paths assuming SysV saved registers, ordinary stable
row memory, returning helper calls and three terminal diagnostics.
It removes a forced ZF edge and then filters impossible old-word
comparisons. 40 structural paths become 24, of which 10 call L1.
These counts retain both size-clear branches even for insertion.
They are upper bounds on paths, with no claim of state feasibility,
insertion helper semantics, unwinding, full outer CFG, business trigger,
or runtime equivalence. No captured code ran.

## Evidence

Change types: non-ui

Test results: run from repository root with Python 3, Capstone 5.0.7,
pyelftools 0.32 and the existing #115 FDE index. Five in-memory byte
mutations bypass SHA checking and must fail their named checks for
tuple offset, sentinel, old field, size condition and leverage condition.
The first make verify timed out on the earlier checkout and its retry
passed. Commands for the refreshed checkout follow.

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-nested-risk-078-proof
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/078cargo" cargo +1.95.0 test --offline --locked --manifest-path src/node115-risk-leverage-update/l1/Cargo.toml >work/078cargo.log 2>&1
grep -E '^test (tests::|result:)' work/078cargo.log
python3 "$p/verify.py" >work/check078
cmp work/check078 "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

Offline logs: offline.log and child.log. Test order and timing may vary.
