# RE-009 #3910 · MessagePack write-error Debug placements

All **nine previously conditional operands** can be predicted without
reading the three formatters. The three names have matching evidence
from linker order and from users of adjacent data. The six I/O calls
identify three helpers through disjoint formatting references. These
are empirical layout inferences specific to this build. A different
section order can change the answer.

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. No execution of the node or inspection binaries.
These three existing intervals belong to Foundation, dependency
`vendored-crates`. No new bytes, ownership changes or acceptance claim.

| FDE start | Display adapter used for grouping | +0x4c name | +0x96 and +0xfc I/O | Raw | Prior | Predicted |
| --- | --- | --- | --- | ---: | ---: | ---: |
| 0x25eaba0 | 0x24a7c50 | 0x5f25f2 | 0x24a7830 | 291 | 315 | 326 |
| 0x3d525a0 | 0x46dd7f0 | 0x7bd730 | 0x46dcf90 | 292 | 316 | 326 |
| 0x57d0ec0 | 0x5616320 | 0x93657e | 0x56161a0 | 291 | 314 | 326 |

The [checkpoint and marker study](../RE-009-i3910-db-markers/)
left these three fields per function masked. Its nearest-copy choices
were correct. The [AGY placement](../RE-009-node115-agy-storage-relocation-fields/)
recorded the observed operands. [verify.py](verify.py) opens both
historical placement records only after constructing the new predictions.
The prior column counts raw equal bytes in the masked result. All 978
predicted bytes agree with both node #115 and the already placed AGY bytes.

## Independent layout test

[layout.py](layout.py) reuses the original image reader, which checks
the digest and blanks all nine historical subjects, 2,647 bytes in
total. No target function body contributes to its own placement. The
seven 796-byte rmp-serde formatter FDEs are disjoint. Each calls the
same hidden child twice. The replay checks dispatch, the two other
payload paths, the formatting punctuation, the isolated 16-byte
InvalidDataWrite and the PadAdapter table and callbacks. Those establish
six of each child's nine operands. The two 326-byte Rust models with
I/O and String payloads have identical fixed bytes. Only the I/O model
supplies a nine-byte thunk through the std repr_bitpacked Debug slot.

The remaining test compares **which Display adapter other functions
use**. It never minimizes the distance between a hidden function, a
string or a candidate helper.

1. Find all 44 copies of the compiled 19-byte string slice Display adapter
   whose GOT entry leads to Formatter::pad. Scan each possible four-byte
   displacement in the redacted text. Decode from the containing FDE and
   retain direct branch and RIP-relative forms ending at that field.
   There are 16,002 LEAs of these adapters in 3,414 exterior functions.
2. For any function, find the preceding and following distinct FDEs
   containing such a use. Its possible labels are the adapter addresses
   named by either of those two FDEs. A mixed bracket keeps both labels.
   For each of the seven parents the two sides agree. Parents of the same
   hidden child have the same label. The separate String and slice Debug
   paths independently agree. Each child's own bracket includes its
   parent's label, even at 0x3d525a0 where two labels remain.
3. Enumerate all eight I/O thunks that jump through 0x64e1878 to
   0x5ca7ea0. Exactly one candidate's bracket includes each parent label.
   The same symbol occurs in both call relocations of the compiled child.
4. The three 18-byte InvalidMarkerWrite names have no other observed uses.
   Instead inspect users of the first byte **after** each name. The three
   addresses 0x5f2604, 0x7bd742 and 0x936590 have 11, 1 and 2 such uses.
   Intersect their callers' possible labels for each name. The middle
   name retains 0x1699c10 and 0x46dd7f0. Only the latter occurs among the
   three parent labels. Each parent group selects a single name. This
   assignment also agrees with the separate linker-order test below.

[layout.json](layout.json) gives the bracketing FDEs, candidate sets,
parent groups and selected destinations. [support.tsv.gz](support.tsv.gz)
retains all 16,016 decoded uses in address order. The columns are FDE
start, site, destination, mnemonic and instruction hex. Addresses are hex.
The scan does not cover arbitrary computed addresses or indirect callers.

## Compiler and linker controls

[unit.rs](unit.rs) is compiled three times as independent Rust crates
using vendored rmp 0.8.15 and rmp-serde 1.3.0. [app.rs](app.rs) keeps
all three paths. Rust 1.95.0, LLVM and LLD 22.1.2 agree with node
#115's compiler comment. [build.sh](build.sh) uses optimization level 3,
overflow checks, 16 codegen units and ThinLTO. Only the vendored serde
build scripts run. The three ordinary versus perturbed links use the
same post-ThinLTO objects and retain relocations.

[compiler.py](compiler.py) extracts the complete Rust ET_REL functions
and checks all three parents, children and helper paths against each
link. [compiler.json](compiler.json) contains the sections, raw operand
records and linked controls. The 18-byte marker comes from a private
allocated section with alignment 1 and no SHF_MERGE flag in the same
object as the child. The three distinct input sections survive the
ordinary link in child order. The 16-byte InvalidDataWrite and
InvalidDataModel constants instead occupy mergeable 16-byte sections.
Each folds to one address. In node #115 the three other non-mergeable
names InvalidValueWrite, DepthLimitExceeded and UnknownLength occur
seven times apiece. Sorting each set by address predicts all 21
corresponding parent references.

| Link | Child crate order | Name order | I/O helper order |
| --- | --- | --- | --- |
| Ordinary | abc | abc | abc |
| Reverse data sections | abc | cba | abc |
| Shuffle code with seed 19 | cab | abc | bca |

This disproves an unconditional order rule. The compiler experiment
demonstrates one possible layout and the effects of perturbing it.
No original linker map or unique crate partition has been recovered.

## Controls and limitations

* [controls.json](controls.json) records 20 other I/O calls in ten
  disjoint FDEs. The bracket rule gives the sole correct destination for
  18. At 0x2e68ac1 and 0x2e68c47 it admits both 0x2e71450 and
  0x2e94200. The former is observed. Two of the eight equivalent I/O
  thunks have no surviving text-relative or dynamic users. External
  references alone cannot force all six hidden calls.
* A second pass changes the nine erased windows to 0xcc and also
  hides all 20 I/O control operands and 21 parent names. The predicted
  operands, Display evidence and bracketing records remain identical.
* [ablation.json](ablation.json) tests sensitivity to the Display
  evidence. Omitting any one of 3,414 user FDEs still selects the same
  answers when mixed brackets are allowed to intersect across a group.
  Both alternating halves and all three interleaved thirds also suffice.
  Only three of four quarter samples retain identification. Thinner
  samples fail more often. These related observations are retrospective
  within one binary and do not estimate accuracy on other builds.
* [records.json](records.json) records the compiled operands, conditional
  fields, FDE/CFI checks and raw differences. Each emitted field starts
  at zero. Placement writes only signed `S + A - P`, with A = −4.
  [placed.bin](placed.bin) concatenates the resulting 326-byte functions
  in table order. All 23 competing name/helper combinations per function
  fail. So do all 978 one-byte mutations, shifted bases and truncations.

## Replay

Run from the repository root. [offline.log](offline.log) used Python
3.12.14, pyelftools 0.33, Capstone 5.0.7 and NumPy 2.4.4. This pass
needs the pinned ELF as data and no Rust toolchain.

```sh
p=research/work-items/RE-009-i3910-marker-errors
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256"
OPENBLAS_NUM_THREADS=1 nice -n 17 python3 -OB "$p/verify.py"
```

To reproduce [compile.log](compile.log), use Linux x86-64 with Rust
1.95.0 via rustup, the Rust LLD linker and a system C compiler. Choose
a fresh build directory. Two builds under separate paths on one existing
Boat worker used one CPU and reproduced all three link digests and the
complete captured object and link records.

```sh
w=work/marker-errors-replay
nice -n 17 bash "$p/build.sh" "$w"
nice -n 17 python3 -B "$p/compiler.py" "$w"
```
