# RE-010 #3912 · JSON order settings at 0x46af290 and 0x46b79c0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3fbf9e2bd91. Offline compiler outputs and static inspection only.
No captured program execution. No gate change.

## Which readers are these?

[The tracker investigation](../RE-001-i3914-tracker-modes-115/) links
the 114 names of VoteGlobalAction to JSON and MessagePack. [verify.py](verify.py)
rechecks that path. The name supplied to the MessagePack visitor resolves
the type of each JSON reader. Both have identical fixed instructions.

| Variant | Rank | JSON arm in 0x4730610 | Child | Type | Tag |
| --- | ---: | ---: | --- | --- | ---: |
| mmm | 106 | +0x412 | 0x46af290 | TrailingStopSettings | 126 |
| kkk | 104 | +0x1662 | 0x46b79c0 | TwapSettings | 124 |

The first JSON table selects bare strings. The second selects keys in
objects. Each has five targets covering e, n, t, m and failure. The m
arm consumes a u64 through 0x3ef3110. The interpreter repeats the
[660 comparisons](../RE-001-i3914-tracker-modes-115/cases.json)
on the child, action, quorum and two state forms. The 270 successes
and 390 errors agree with the saved results including cursors. Swapping
the two action arms or any of the four e slots to n is detected.
The harness models error construction, copies and release. It makes
no error-text or nonempty state ordering claim.

## Compiler comparison

The original trading-state build produced
[744-byte readers](../RE-010-i3912-vote-json-dispatch-115/).
[settings.rs](settings.rs) uses the same four serde variants with
a newtype around u64. With Rust 1.95.0 (59807616e, LLVM 22.1.2),
ThinLTO and overflow checks, skipping mem2reg in SROA gives 802 bytes
in the small probe. The two stores of the error result follow the
later error call. With LLVM static-likely-prob set to 75 the stores
follow the first call at +106. The second path jumps to the stores at
+111. This gives both 805-byte bodies. The extra two-field record in
the probe exercises the types together. Without it, TrailingStopSettings
had four extra terminal CFA no-ops. This record is a compiler input.
Neither the type grouping nor these compiler options establish the
original source or flags.

Two fresh builds gave identical [compiler records](objects.json.xz).
[The comparison](offline.log) requires the entire CIE, FDE and LSDA
including padding. Per function 718 bytes match before placement and
717 lie outside 22 compiler relocation fields. The verifier checks
instruction operands, ten signed table entries, five objects, four
nested slices and a method reference. Each signed displacement is
computed from the decoded #115 destination, field position and
compiler addend. All 1,610 placed bytes match with no mask. Changing
each of the 44 addends in isolation loses equality.

Five direct calls per reader agree on fixed code and unwind. The calls
at +107, +139, +518 and +787 reach functions of different lengths.
The log gives the sizes and destinations. No external unwind routine,
indirect call or helper body is credited. Whole-ELF identity remains open.

## Reproduce from the repository root

Use Python with Capstone and the locked vendored dependencies in
[the reader build](../RE-001-i3914-reader-operands-115/build.py).
The probe builds objects only. The verifier also runs with no build
directories to check the archived records.

~~~sh
p=research/work-items/RE-010-i3912-json-settings-805-115
d=$(mktemp -d work/settings.XXXXXXXX)
export CARGO_BUILD_JOBS=3
python3 -B "$p/build.py" "$d/one"
python3 -B "$p/build.py" "$d/two"
python3 -B "$p/verify.py" "$d/one" "$d/two" | diff - "$p/offline.log"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
~~~
