# RE-007 #3916 · risk · part-risk-52 · deficit vector cleanup

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `f7af0efa5b74dcab057d07570eaa72276c5af13e`. MIT. Static target analysis only.

## Question and changes

When isolated available margin fails after a cross deficit has been accumulated,
which cleanup owns the result buffer? This adds a boundary test in
`src/node115-risk-available-margin/src/am.rs` and a verifier, raw log and manifest
here. No production logic, registered windows or gates change.

The seed list was empty. The six assigned starts all have relocation-qualified
windows. In particular the older extent failures have been superseded.
The assigned lib.rs imports the clearinghouse tier, resolver, user-state and
position-summary modules directly. Its am.rs implements lookup, folds and
deficit collection. The existing mode_classification integration test covers
mode 2. The separate MIT RE-007-node115-margin-folds harness supplies the
registered compiler comparison for deficits, with rows, book, margin and
vendored jemallocator. Its book helpers are models. We test the actual assigned
crate separately and do not equate its machine code with that harness.

## Evidence and placement

The registered 0x3beb390..0x3beb700 text still has 52 raw differences in 13
four-byte RELA fields and 828/828 equal elsewhere. The new candidate for
the coordinator is **112 bytes of associated unwind metadata**. No new text
credit. The verifier computes placements before comparing either record.

* Decode the caller FDE at 0x3914420. The direct call at 0x3914520 supplies
  the function start. Decode the header index and adjacent exception-bearing
  peers at 0x3beac00 and 0x3bec100. The preceding record end gives 0x1242204.
  The compiler FDE ends exactly at the next peer record. Both peers reference
  CIE 0x103d604. The compiler CIE matches its format outside the personality
  reference. Personality implementation and placement remain unproved.
* Predict LSDA placement by contiguous packing immediately before the next
  peer's LSDA, using the compiled section size and alignment. This yields
  0x2f6d7c. The prediction is local to these neighbors. All 28 bytes match,
  including padding, with no relocations.
* Recompute the CIE backward distance at +4 and apply both ELF R_X86_64_PC32
  relocations at +8 and +17 as S + A - P, with zero addends. Raw FDE agreement
  rises from 73/84 to 84/84, including the entire call frame program.
  No masks on either metadata record. No instruction changes. The log includes
  compiler text hex, actual ELF relocation offsets, kinds, addends and symbols,
  original xrefs and cleanup disassembly. The other existing harness in
  RE-007-i3916-risk-rebuild-available-operands produces 868 bytes and a final
  LSDA range of length 34 instead of 46. This comparison does not isolate
  every compiler input.

## Observations and interpretation

All four action-zero ranges are decoded from ULEB128. The totals, event,
first growth and unwrap call sites lead to +836, which jumps to +838.
Iterator advancement, isolated available at 0x3beb64c and the second growth
lead directly to +838. The last range has no pad. The available callee's
unsigned bounds branch reaches the call through 0x64df620 to 0x1680cbf.
The cleanup saves the exception, tests [rsp+16], skips release for zero,
otherwise loads [rsp+24] and passes 48 times the first word with flags zero
to 0x635de30. Both paths resume via the ELF _Unwind_Resume PLT entry.

Together with compiler symbols and Vec layout this supports capacity-based
release of a partially built Vec<Deficit> followed by propagation. It does
not prove allocator internals or runtime behavior of a captured node.
The new Rust test uses index 3 with three oracle rows and balances 0 and -3.
The cross-only call succeeds, collection unwinds, and adding the fourth row
yields one or two results with isolated value 320 - 500 - 80 = -260.
The test observes propagation and recovery. Release is supported statically.
Controls redirect the middle LSDA pad to the other valid entry and to +872
past release, and displace the LSDA pointer by four bytes. All are rejected.

## Replay from repository root

Requires Python with capstone and pyelftools. The verifier runs cargo +1.95.0
test on the assigned manifest and build on both harness manifests, each with
--release --offline --locked -j2, using work/ targets and -C save-temps for builds.

```sh
p=research/work-items/RE-007-node115-part-risk-52-proof
python3 "$p/verify.py" >work/r52-replay.log
cmp "$p/offline.log" work/r52-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

make doctor passed. make verify failed before and after the source test on
an unrelated verify_packets digest mismatch for
`../../../tools/node115_lu_bintableinit_caller_6sites.py`. No shared fixes
attempted. Full suite, hosted CI and integration are outside this isolated run.
