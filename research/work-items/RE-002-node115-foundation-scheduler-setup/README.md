# Foundation blocking calls and Tokio scheduler setup

RE-002 and RE-001, issue #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the longer scheduler setup and its incoming Foundation calls be
placed without reading their own destination fields?

## Result

| Whole FDEs | Bytes | Raw bytes before | Raw bytes after | Fields left |
| --- | ---: | ---: | ---: | ---: |
| 36 Tokio scheduler setups | 42,084 | 36,949 | 42,084 | 0 |
| 20 Foundation dispatchers and 7 nested captures | 15,322 | 15,058 | 15,144 | 54 |

Only the Tokio dependency ranges are new. The caller changes replace 27
earlier placements. [Previous records](previous.json) preserve their
provenance, original masks and links to both prior packets. Each caller
still has two zero PLT32 operands for the same application operation.
No additional first-party bytes enter the denominator.

## Evidence

* [Build](build.sh) uses the MIT capture adapter from
  [Foundation blocking](../RE-001-node115-foundation-blocking/), Tokio
  1.53.1 from its locked registry source (MIT), the existing
  [allocator lock](../RE-001-node115-foundation-occurrences/Cargo.lock)
  and [driver](../RE-001-node115-foundation-blocking-handoff/driver.rs).
  The adapter includes src/node115-base/src/blocking.rs. Twelve macro
  expansions plus the three existing functions give fifteen different
  Rust FUNC symbols with one complete [compiler body](original.bin).
  The 43 RELA records have addend -4. There are 21 GOTPCREL, 11 PC32,
  ten PLT32 and one GOTTPOFF. The report drops compiler-local .llvm.
  suffixes from operand labels only.
* Four codegen units gave the shorter form. A three-unit default build
  with fifteen captures gave 1,287 bytes. Limiting the rlib inliner to
  120 leaves a call to push_back_or_overflow at operand 342. ThinLTO
  then yields 1,169 bytes. Keeping an io::Error drop pointer in the
  extra captures retains an address argument at 1059. Moving it to the
  driver retention function gives a [second compiler body](alternate.bin)
  with MOV instead of LEA before the call to 0x5a4b8f0. All 36
  [placed controls](rejected.bin) fail only at byte 1060. An earlier
  attempt without the retention reference produced no such control.
  These are sufficient build conditions. Original build flags remain unknown.
* [Replay](rebuild.py) checks all 44 FDEs of that size. Exclude the 43
  four-byte operands and three opcode bytes for the one TLS relaxation
  only for candidate selection. Thirty-six agree at all 994 ordinary
  offsets. The [report](comparison.json) retains every mismatch in the
  eight other FDEs. No addresses in the candidate are needed to select it.
* For each held-out FDE the other 35 agree on 41 destinations, including
  the merged task cleanup at operand 1116. The already checked
  [runtime builder](../RE-002-node115-tokio-builder-link/) at 0x5cf9600
  supplies -0x1130 from operand 3344. Recreate the x86-64 initial-exec
  to local-exec rewrite from 4c8b3d to 49c7c7 at 28 and write the signed
  immediate at 31. All remaining displacements use S - (P + 4).
* Operand 535 varies. Independent RELATIVE references to drop_abort_handle
  at 0x5a90a60 in slot five locate 36 tables. Each has seven pointers
  to the same seven FDE starts, followed by 88, 32 and 48. The unrelocated
  bytes and callback order agree with the Rust objects. The other 35
  schedulers consume 35 distinct tables. Assign the remaining one to
  the held-out FDE. The one-to-one hypothesis succeeds in all 36 trials.
  The final scheduler comparison uses no masks.
* Decode the [earlier survey](../RE-001-node115-blocking-references/)
  from each FDE start. Two LEAs to base/src/u.rs line 531 column 9 and
  a single direct call within 44 bytes after one of them distinguish
  50 callers. The single reference to 0x648f2e8 in 0x452aab0 has no
  such call. The 14 callers using 0x64375a8 consume the 14 independently
  [registered short setups](../RE-002-node115-tokio-blocking-link/).
  The 36 using 0x649db00 consume the long setups. Within each set,
  withhold one caller, subtract the remaining distinct destinations
  and predict the missing one. All 50 agree. Only the five short and
  22 long calls already in the two Foundation packets change.
* [Independent tests](../../../tests/test_foundation_scheduler_setup_115.py)
  undo the caller placements, decode the calls, try every other table
  and scheduler within each cohort, shift every new operand by eight
  and flip a bit at every scheduler byte. Compare the full
  [placed stream](placed.bin) in report order. All controls fail as expected.

These are conditional placements from other target observations. They
do not establish uniqueness across builds or reproduce a whole linker
layout. Table bytes, callback identities, other helpers, global data,
TLS initialization, relocation tables and unwind records are outside
the code claim. In particular the poll and slow join callbacks still
need separate comparisons. The other 23 callers are cross-checks only.
No runtime, component identity or whole-node gate changes.

## Reproduction

Use the checkout containing this packet and its pinned Rust sources.
Rust 1.95.0, LLVM 22.1.2, Python 3.14.10 and Capstone 5.0.7 were used.
The [offline log](offline.log) includes source hashes and both fresh runs.
The scheduler driver, node and visor are never executed.

```bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:tools
p=research/work-items/RE-002-node115-foundation-scheduler-setup
w=$(mktemp -d work/setup.XXXXXXXX)
git show a681f810381e66803792dae87db2996604621215:research/byte-windows.json > "$w/old.json"
for r in one two; do
    bash "$p/build.sh" "$w/$r"
    python3 -B "$p/rebuild.py" "$w/$r" "$w/old.json" "$w/$r-report"
    for f in "$w/$r-report/"*; do cmp "$f" "$p/${f##*/}"; done
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tests/test_foundation_scheduler_setup_115.py
```
