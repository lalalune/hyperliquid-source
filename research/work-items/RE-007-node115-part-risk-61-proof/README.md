# RE-007 #3916 · part-risk-61 · five-mode book summary

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base 2c805381113feb492106d1a1f7125d14f4204835 plus this change.
MIT, non-UI, offline static comparison. No captured code ran.

## Scope and changes

The registered node115-risk-available-margin-shortfall-3bebd70 has 830/898
raw bytes and prior full placement in RE-007-i3916-risk-rebuild-shortfall-operands.
The seed list is empty. The margin unit uses rows for deque/tree iteration,
oracle marks and signed quantities directly. It inlines the initial calculation.
It does not call book::summary. The latter still ignored all three of its
mode, cap and store arguments. This change addresses that interface and
compares its own output against node115-risk-position-summary-448b800,
previously 326/359 raw in RE-007-node115-position-summary.

Under src/node115-risk-initial-shortfall the book manifest and generated
offline lock add the existing clearinghouse path dependency and its local
dependencies. book/src/lib.rs now dispatches all five requirements and calls
the real resolver, maintenance and backstop implementations. It adopts
the repository's reduced-alignment isolated details layout and changes the
probe API to use Details, the real Store and NonZeroU8. Only the capped arm
consumes the cap. Nonzero divisors and covering tiers are valid-input
assumptions. Packing models pinned rustc output. Earlier local flat-result
trials produced 392 and 408 bytes and failed the extent comparison.

## Observations and inference

The verifier parses actual unwind records and checks the compiler FDE.
The available-margin call at 0x3beb901 uses the unique GOT slot for
0x448b800..0x448b967. Capstone decodes 102 instructions, 13 direct branch
edges and a five-way indirect dispatch. At +0x73 unsigned cmovb selects
the smaller divisor. The table arms read a dword at position +56. Mode 1
writes the separate balance and requirement at +32 and +40. The earlier
position-summary and RE-007-i3916-risk-rebuild-margin-operands packets
supply helper identities and interpretation.

For coordinator review, the existing 359-byte row has 33 raw differences.
All 323 fixed bytes and 36 operand bytes agree under nine ELF expressions.
No mask or machine-code edits. This is incremental placement evidence for
the same FDE. Do not count another 359 bytes of coverage.

* The unplaced compiler hex, field offsets, types (2 PC32, 9 GOTPCREL),
  addends and helper FDEs are in offline.log. Each expression uses the
  symbol or slot address plus addend minus field VA. Six GOT references
  use unique R_X86_64_RELATIVE records in .got keyed by helper FDE.
* The first compiler table relocation determines a unique aligned .rodata
  word whose signed displacement reaches that block. All five PC32 entries
  then agree at that base (20 bytes). The summary LEA is excluded from
  this search.
* The other two PC32 symbols map by source site to the equivalent mark
  unwrap and isolated addition sites in the disjoint shortfall FDE.
  The peer LEAs are read directly, independent of earlier placement results.
  position.rs 204:57 is unique. impl_ntl.rs 70:1 has ten copies. Selecting
  the isolated-add peer among them is a semantic inference checked against
  the withheld field. Compiler source paths and Location payloads differ.
  The event counter remains local. Helper bodies, unwind byte identity,
  final executable placement and full risk equivalence remain open.

## Replay

Run from the root with rustc +1.95.0, Python, Capstone and pyelftools.
The verifier uses two Cargo jobs, a fresh work directory and locked offline
inputs. It runs book, margin and rows tests, emits the optimized book object,
then links the real ThinLTO release probe with saved temporaries. Exact
Cargo arguments are in build() in verify.py.

```sh
d=research/work-items/RE-007-node115-part-risk-61-proof
python3 "$d/verify.py" >work/risk61-replay.log 2>work/risk61-build.log
diff -u "$d/offline.log" work/risk61-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Nine tests passed. New cases check both modes for all five arms with
notional 123, leverage 8, builtin 5 and cap 3 (0,15,12,8,41), plus
caps 3/4/5 around leverage 4 at 2^32-1 and 2^32. Existing tests cover
overflow, invalid marks, non-one mode, flat/tree folds and MIN saturation.
The 898-byte unplaced release fold equals the prior bodies.bin. All 379
single-bit mutations of the target body and table buffers were rejected.

make doctor passed. make verify stopped in verify_packets.py on an unrelated
digest mismatch for src/node115-agent-erase-state/nonce.rs on the tested
base. Earlier f7af0efa5b stopped on tools/node115_lu_bintableinit_caller_6sites.py.
No shared evidence, gate or registry edits.
