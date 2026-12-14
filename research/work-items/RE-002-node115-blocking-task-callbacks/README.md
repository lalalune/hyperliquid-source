# Foundation blocking task callbacks

RE-002 and RE-001, issue #3906. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Which task callbacks and unwind helpers can be reconstructed from the
[scheduler setups](../RE-002-node115-foundation-scheduler-setup/) and
[worker handoffs](../RE-001-node115-foundation-blocking-handoff/)?

## Result

The [linked stream](placed.bin) matches 10,378 of 10,378 code bytes in
24 complete FDEs without masks. The initial compiler bodies matched 8,685
bytes. All ranges are dependencies. Of those, 19 new entries total 9,773
bytes. Five replace masked candidates, retaining the [old rows](previous.json)
and their original owners.
The concurrent [runtime drops](../RE-002-node115-tokio-runtime-drops-link/)
result matched 42 of the same Handle destructors in the initial survey.
All 42 agree. Leave those registrations intact and report only the disjoint
callback changes here. There is no first-party or gate increase.

| Operation | FDEs | New | Initial raw | Final raw |
| --- | ---: | ---: | ---: | ---: |
| Poll | 2 | 2 | 1,954 | 2,368 |
| Slow join release | 3 | 3 | 1,676 | 1,968 |
| Cancellation | 3 | 3 | 1,309 | 1,566 |
| Completion | 3 | 3 | 2,252 | 2,667 |
| Poll guard | 3 | 3 | 647 | 765 |
| Cell destruction | 3 | 2 | 458 | 564 |
| Schedule, deallocate, abort, shutdown | 7 | 3 | 389 | 480 |

The old handoff verifier excluded two bodies because it could not account
for TPOFF32 in the catalogue at the time. That operand is now supported.
The older comparison remains intact. Its exact JSON replay still rejects
the newer registration split. Reindexing by FDE start and checking each new
prior ID recovers the same 26 rows and 13,160 compiled bytes.

## Independent address checks

* Two fresh builds used rustc 1.95.0 with LLVM 22.1.2, ThinLTO, PIC,
  checked arithmetic, Tokio 1.53.1 (MIT) and tikv-jemallocator 0.6.0.
  The earlier MIT adapter and its lockfiles are unchanged. The one-unit
  build supplies the new compiler sections. Both unit partitions are
  required for the historical comparison. Compiler-local .llvm. suffixes
  are removed only from operand names in the new report.
* [Replay](rebuild.py) selects complete Rust FUNC sections by symbol and
  size. Across equal-sized FDEs, temporarily omit each four-byte compiler
  operand and the three opcode bytes of each specified TLS relaxation.
  The [report](comparison.json) preserves these fields, unplaced images,
  initial differences, all candidate addresses, tables, destinations and
  shifted controls. Of 19 FDEs of 1,184 bytes, two match. Of 47 of
  656 bytes, three match.
* ELF RELATIVE records at slot four of the join tables yield three
  distinct seven-method tuples. The 14, one and 36 tables end in
  88, 32 and 48. Their output methods at slot three already have exact
  placements. Their calls at operand 337 identify the three 185-byte
  stage destructors. The deallocation, abort and shutdown methods agree
  on the cell. Omit the measured method from that agreement. Predict
  the closest whole 111-byte trailer match to each cell. Each predicted
  trailer was independently registered with an exact comparison.
* Cancellation, completion and guard candidates separate by their stage
  calls. Shutdown independently calls cancellation and tail-jumps to
  completion. Each poll also calls those two helpers and its own guard.
  This cross-check works for the third table as well, but its poll at
  0x3d17070 spans 1,364 bytes. It is a witness only.
* For each matching poll, resolve the compiler's four jump-table PC32
  expressions to body offsets 119, 189, 757 and 203. Search aligned
  .rodata for a unique table satisfying all four equations. For the
  local messages choose the nearest matching literal to that table and
  the nearest matching location record to the first task table. Match
  the Tokio path suffix, line and column. Independently the output
  callback's data pointers plus 34 and 24 predict the first two fields.
  The other 40 choices fail, even where their messages are identical.
* The runtime builder at 0x5cf9600 supplies the signed context offset
  -0x1130 for all 16 GOTTPOFF rewrites. Panic count at 0x5c9f140
  supplies -0x460 for 26 local-exec TPOFF32 references. Add zero or
  eight according to the TLS object's field. The latter use clears
  the byte at -0x458. No rewriting occurs on the local-exec operands.
* Require unanimous predictions from all other matching FDEs for
  shared references. Every PC-relative operand uses S - (P + 4).
  All 445 single-operand shifts by eight fail. The
  [separate checks](../../../tests/test_blocking_task_callbacks_115.py)
  decode calls and tail jumps, test the alternate data placements,
  recheck the census, flip one bit at every linked byte and restore
  the earlier compiler bodies from their pinned offsets.

| Tables | Poll | Join release | Stage | Cell | Cancel | Complete |
| ---: | --- | --- | --- | --- | --- | --- |
| 14 | 0x2b1f600 | 0x2b18580 | 0x2ab7860 | 0x2aba1d0 | 0x2b319b0 | 0x2b33e90 |
| 1 | 0x3d17070 (excluded) | 0x3d16de0 | 0x3d0c0b0 | 0x3d0d830 | 0x3d17710 | 0x3d17920 |
| 36 | 0x5a93140 | 0x5a91160 | 0x5a40120 | 0x5a39b30 | 0x5a99990 | 0x5a99ba0 |

These linked windows depend on disjoint target observations and explicit
placement hypotheses. Identical machine code cannot establish original
Rust type arguments. Table observations, data, unwind records, relocation
sections, TLS initialization, further helpers and scheduler behavior
remain outside the comparison. No executable probe, captured node or visor
ran. The first-party application calls remain open.

## Reproduction

Run from the repository root with the locked sources cached. See the
[offline excerpts](offline.log) for compiler versions, source hashes,
the failed literal replay, and both corrected comparisons.

```bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:tools
p=research/work-items/RE-002-node115-blocking-task-callbacks
b=research/work-items/RE-001-node115-foundation-blocking
a=research/work-items/RE-001-node115-foundation-occurrences
d=$(mktemp -d work/task-callbacks.XXXXXXXX)
git show b39727a5728b4c0f36c45f44cc99481a7a402b88:research/byte-windows.json > "$d/baseline.json"
for r in c d; do
    w=$d/build-$r
    CARGO_TARGET_DIR="$PWD/$w/tokio" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 \
        cargo +1.95.0 build --release --locked --offline -j2 --manifest-path "$b/Cargo.toml"
    CARGO_TARGET_DIR="$PWD/$w/allocator" cargo +1.95.0 build --release --locked --offline -j2 \
        --manifest-path "$a/Cargo.toml"
    for u in 1 4; do
        bash "$b-handoff/build.sh" "$w/tokio/release/deps" "$w/allocator/release/deps" "$w/$u" "$u"
    done
    python3 -B "$p/rebuild.py" "$w" "$d/baseline.json" "$d/report-$r"
    for f in "$d/report-$r/"*; do cmp "$f" "$p/${f##*/}"; done
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tests/test_blocking_task_callbacks_115.py
```
