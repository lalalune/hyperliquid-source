# RE-009 #3910 · Checkpoint visitor and constructor references

Linux x86-64 node #115 only. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Input checkout `6c8e49ef0dc774a5656a14251c907e4bd627f446`. Static comparison only.
The 22 full FDEs in `scope.json` are existing ABCI rows referenced by the
checkpoint traversal. The comparison retains the previous IDs, owners, source
history and target hashes. `comparison.json` includes the corresponding rows
and columns of `RE-009-i3910-rayon41/{slots,nested}.tsv`.

| Stage | Equal raw bytes out of 15,175 | Complete raw bodies | Masked fields |
|---|---:|---:|---:|
| Existing candidates in `previous.json` | 14,259 | 0 | 233 |
| First joint forecast | 15,173 | 21 | 0 |
| Revised forecast | 15,175 | 22 | 0 |

The prior 233 masks covered 932 bytes. The new candidates gain 916 raw bytes.
Of the 268 original Rust fields, 108 are PC32, 51 PLT32 and 109 GOTPCREL.
The forecast independently places all 35 fields already resolved upstream.
All 268 final endpoints and the previous mask status are in `fields.tsv`.
For indirect calls the endpoint is the slot. The indirect column records a
known RELATIVE target where present. External imports remain dynamic.

## Prediction boundary

`model.py` walks each candidate back to its licensed Rust object record and
projects the body, offset, addend, relocation kind and compiler roles into
`models.json`. The five primitive writers have compiler-local displacements.
The projection clears those four-byte fields too. `SOURCES.sha256` pins the
compiler and background records. The input tables include earlier observations
and inferred layouts. Prior evidence including traversal records was inspected
during exploration. This test establishes a rerunnable **programmatic** joint
holdout. It makes no claim that the original source hypotheses or their authors
were blind to all previous work.

Before indexing code, `exterior.py` authenticates the image and overwrites all
22 complete intervals together in memory. It excludes them from the FDE
search, rejects overlapping reads and checks the exact .eh_frame extents.
Both 00 and CC fills give identical predictions. The programs computing a
forecast use the projected object models, independently emitted probes,
disjoint code and outside data. They do not use the prior target binding
columns, previous placements, relay TSV rows or target body digests to select
among candidates. A data pointer may identify a held entry by address. Its
body remains inaccessible. Comparisons use the original authenticated image
only after a forecast is fixed.

1. **164 exterior fields.** Complete object matches outside the holdout identify
   two constructor siblings, seven primitive writer siblings, 180 maps, 91
   lists and 22 groups. Common symbols must agree at every witness. Dynamic
   imports, PLT decoding and the separately compiled leaf buffer identify the
   remaining special cases. `forecast.json` records roles and witnesses.
2. **26 collection fields.** `collections42.py` uses matching group arity,
   repeated count descriptors, companion and nested visitors, and nearby
   descriptor runs. Five new tables fit a single 40-byte gap between
   neighboring references and have the expected size and alignment. Four
   map step helpers are selected by Rust object matches within the interval
   of other callers in the family. Two possible bodies remain in the
   second case. Only one has a peer with the same value and count methods.
3. **48 fields from ordered runs.** Of 2,662 plausible 40-byte tables with
   valid +24 and +32 targets, 53 lack both an observed exterior RIP-relative
   LEA and an incoming RELATIVE address. After accounting for the collection
   gaps, the remainder form six runs, allowing up to two intervening tables.
   `geometry42.py` symbolically follows the compiler stack writes and matches
   candidate sizes to receiver field gaps in first-use order. Field gaps are
   upper bounds. Only assignments shared by every compatible solution for
   the unique run permutation are selected. The context receiver has 12
   possibilities and contributes zero determinate positions at this stage.
4. **30 further receiver fields.** `joins42.py` records disjoint evidence for
   specific assignments, including cleanup and iterator shapes for address
   sets, Staking method pairs, independent context readers and serializers,
   FeeTracker writer calls, ExchangeMisc option tests and Bridge2 fields.
   These are local hypotheses. The initial Bridge2 dword prediction failed.

## The rejected field

`FROZEN.sha256` commits the first scripts, compiler results and forecast.
`disclose.py` printed the failing site only, `0x44e7090+0x188`, leaving its
actual destination undisclosed. The first forecast selected `0x648a248`
because three other writers load a dword at receiver offset 484. Their
callees supply the missing distinction. Following the path documented in
`RE-011-i3917-bridge-state-rmp`, `boolean.py` verifies the `oaw` key, loads
and direct calls at three sites. Each callee uses the low byte, ORs it with
`0xc2` and stores a MessagePack boolean marker. Two other visitors share
exactly one raw one-byte descriptor, `0x64884f8`. Its layout and both method
pointers agree with three flag uses elsewhere. This determines the revised
endpoint. `SECOND.sha256` includes this new prediction, the first seal and
the initial rejection log. This is a second hypothesis after a failed test.
The first forecast still exists in `forecast.bin` and `forecast.json`.

After the comparison, `boolean_probe.py` compiled two 488-byte receivers.
An explicit `bool` at +484 with three trailing pad bytes reproduces the
1,131-byte unplaced visitor and gives a one-byte descriptor at the expected
ET_REL field. Moving the padding ahead of the boolean changes the code.
The earlier four-byte upper-bound model also reproduces the function body,
so that match alone cannot distinguish the field type.

## Controls and limits

* Rust 1.95.0, LLVM 22.1.2, Linux x86-64. The six byte-array receivers in
  `normal.rs` reproduce all 6,647 unplaced bytes and field lists. The six
  reordered `swapped.rs` controls fail. Tags distinguish symbols within a
  probe. The opaque arrays model geometry only. Four ThinLTO map builds
  independently check the compiler roles and descriptor shapes.
* The ordinary optimized BTree iterator probes produce 523, 516, 536 and
  516 bytes and give no matches. The separate
  `-Cllvm-args=-dse-memoryssa-defs-per-block-limit=0` experiment gives
  539, 532, 552 and 532 bytes. It supplies helper identities only. The
  production compiler flags remain unknown.
* `controls.py` removes each gap candidate, perturbs one collection width
  and each of the six receiver runs, and verifies rejection. In retrospective
  exterior trials, 90 of 91 single map gaps and 63 of 63 list gaps predict
  an actual leaf. The miss at `0x3c60970` predicts `0x6477980`, the 32-byte
  value for held `0x3c605b0`. All its own fields are 8 bytes. The width
  check rejects the false positive. Given actual run membership for unrelated
  bound-field visitors, six of ten permit 39 determinate placements, all
  correct. Two lack a compatible assignment, one has no unique run and one
  lacks an enclosing descriptor. `controls.json` retains all outcomes.
* The unaligned overlapping LEA search can include spurious references and
  miss references formed by other instructions. An apparent unused table is
  a candidate. The local ordering assumptions are falsifiable and may fail
  on other builds. The probes use MIT reconstruction code and the installed
  Rust standard library. No production link layout, recovered original Rust
  types, transitive helper equivalence, unwind equivalence, node behavior or
  component completion follows from these exact text slices.

## Replay

Run from the repository root with the authenticated local #115 artifact, Python
3.12, Capstone 5 and the installed Rust 1.95.0 Linux toolchain. Use a fresh
scratch destination. The build emits Rust objects only. No captured program
runs. The saved Rust logs retain unused probe warnings.

```bash
set -euo pipefail
p=research/work-items/RE-009-i3910-raylink42
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/SOURCES.sha256"
scratch=$(mktemp -d)
bash "$p/build.sh" "$scratch/objects"
python3 -B "$p/capture.py" "$scratch/objects" | cmp - "$p/capture.log"
python3 -B "$p/boolean_probe.py" "$scratch/objects"
python3 -B "$p/model.py"
python3 -B "$p/forecast.py" | cmp - "$p/freeze.log"
python3 -B "$p/disclose.py" | cmp - "$p/disclose.log"
python3 -B "$p/boolean.py" | cmp - "$p/refine.log"
python3 -B "$p/verify.py" | cmp - "$p/replay.log"
```

`verify.py` replays both hypotheses, examines the live registry before or
after the proposed change, and calls the existing `byte_progress.compare`
at all three stages. It rejects 15,175 one-bit corruptions, 536 endpoint
shifts by one byte, 22 rotations and 22 truncations. `linux.log` records
a fresh build and comparison on a single low-priority Boat CPU. The proposal
and compared bytes reproduce the local SHA-256 values. To regenerate the
proposal in an isolated packet copy, use `verify.py --save --proposal PATH`.
This writes the derived reports and proposal only. No registry edits are
performed. Set `RAYLINK_REPO` to the repository root for an external packet.
