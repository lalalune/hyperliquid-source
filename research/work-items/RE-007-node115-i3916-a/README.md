# RE-007 #3916 — consuming ranked ADL counterparties on #115

Can one outer position consume several rightmost candidates, and when does
it remove a candidate, dispatch both updates, emit a record and advance?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested main bbe2705c14dd7463f0bea77a803a9b3f659015a0. MIT, non-UI.
The supplied lalalune #3916 snapshot is valid but stale. The inventory
(RE-007-node115-risk-function-inventory) identifies 0x446c200 as ADL.
RE-007-node115-adl-multiuser-ranking-boundary leaves its loop unresolved
and its fixtures unrun. RE-001-node115-loc-edge-4470bad identifies a panic
location. The new work joins candidate consumption to the two calls,
record checks and residual loop, with a cross-position integration test.
The existing oracle_close.rs already covers other listed trade functions.
Risk identity remains false. No hosting API or independent live issue check.

## Replay from repository root

Python 3.12.3, Capstone 5.0.7, GNU objdump 2.42, rustc 1.95.0
(59807616e), Cargo 1.95.0 (f2d3ce0bd). No captured execution or emulation.

```sh
p=research/work-items/RE-007-node115-i3916-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" >work/i3916-a.log && diff -u "$p/offline.log" work/i3916-a.log
objdump -Mintel -d --no-show-raw-insn --start-address=0x446c200 --stop-address=0x4472001 artifacts/node/115/hl-node >work/i3916-a.dis
```

Replay checks indexed FDE extents, decodes .text (VA minus 4096),
checks instruction operands and xrefs, builds src/clearinghouse offline
with its lockfile and two jobs, links the Rust test and compares the
standalone driver to 16 manually derived static predictions. The log
includes raw traces and seven source corruption witnesses. No target
output comparison is implied. On initial main bf0aa9064, `make doctor`
passed and `make verify` stopped on the existing tools/elf_index.py
packet digest mismatch after binary and import verification. No changes
to that tool. Full checks and catalogue integration deferred centrally.

## Observations and interpretation

* At 0x446dcf5 the outer signed size at +0x10 enters rsp+0x68.
  Zero advances by 40 bytes at 0x446ee45. Otherwise 0x446dd10 follows
  child[count] (+0x170, count at +0x16a), reading a 20-byte identifier
  at leaf + 32*count - 24. Empty goes to 0x4470e28 (line 1832).
  0x446dec9 and 0x446df1a load the candidate size from +0x10 in two
  lookup representations. Missing or flat goes through 0x446df6c.
* The neg/cmovs and neg/cmovns sequences at 0x446df2b compare unsigned
  magnitudes, including 2^63. At or below the residual magnitude, take
  the candidate's signed size and remove the rightmost entry. Both this
  and the missing/flat path call 0x3903e70, which follows the same right
  spine, selects count minus one and decrements length at 0x3903fac.
  Flat retries without an event. A larger candidate stays and the
  delta is the saturating negative residual. No sign filter here.
* 0x446dfd2 reads the old +0x38 counter and increments with saturation.
  The byte at rsp+0xf orders the pre-update sizes and IDs (nonzero outer
  first, 0x446dff3..0x446e087). Only object byte +0x508 equal to one
  enters the update path. For outer tag zero (rsp+0x6c0), 0x446e0d5
  leads to 0x446e68a. Calls at 0x446e6c0 and 0x446eb7a pass the same
  asset and price, outer ID then candidate ID, delta then saturating
  negation, and stack zero. Each requires word 0x1a2. First and Second
  stop at the respective error edges without modelling unwind.
* 0x446ebac checks unsigned price times absolute delta even on bypass.
  Overflow or low half above 2^63-2 goes to 0x4470bad (line 1903).
  0x446ecad..0x446eccd store price, asset, magnitude and product.
  After the 0x288-byte append, 0x446ed80 adds delta to residual,
  saturating on signed overflow via 0x446edbb. Nonzero retries.
* The integration callback uses the real reconstruction of the nested
  0x4472010 -> 0x42040f0 -> 0x448bc30 cross leg. Initial test incorrectly
  expected reduced entry notionals and PnL-only cash. The observed
  entry values stayed 70,80,30. At 0x448bdea..0x448be07 the cross leg
  stores size and subtracts price times signed delta from cash. With
  price 12 and sizes 7,-8,-3 this gives 184,52,64 from 100 each,
  conserving 300. This checks the inner leg only.

## Trace format and limits

TSV columns are name, inputs, prediction. Inputs are residual, price,
mode byte, outer-first flag, counter, failing call ordinal (zero for none),
then candidate sizes in ascending map order (_ missing). Outputs are stop,
residual, remaining count, next counter, calls [ID:price:delta] and
events [counter:ID:size:ID:size:lots:notional]. ID zero denotes the outer
row. Same-sign, extreme and invalid mode probes are local controls with
no upstream reachability claim. Error traces describe state at the branch.

Rank order, eligibility, asset, price and lookup results are inputs.
Only tag zero and normal helper returns up to the listed cut points are
modelled. No full margin validation, other tag bookkeeping, exact record
serialization, allocation failures, diagnostics or unwind. Events project
selected fields. No registerable compiled window, gate or registry change.
