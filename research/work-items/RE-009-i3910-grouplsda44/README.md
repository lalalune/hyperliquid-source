# RE-009 · #3910 · LSDA locations for the eight large root helpers

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet answers the [open position question in raygroup43](../RE-009-i3910-raygroup43/README.md).
It adds no registered range and makes no component-wide equivalence claim.

**All eight predicted four-byte references agree.** Together with the earlier
fourteen helpers this accounts for the last 32 of 1,788 FDE bytes. The
[replay](replay.log) checks 7,355 bytes of code, all eight complete FDEs
(668 bytes), eight search-table rows (64 bytes), and 580 bytes of exception
tables including 12 padding bytes. There are 96 call sites. Each reference
is the signed little-endian displacement `LSDA − (FDE + 17)`.

| Function | FDE | LSDA | Padded bytes | Reference bytes |
|---|---|---|---:|---|
| `0x41ad070` | `0x1293954` | `0x330da8` | 68 | `43 d4 09 ff` |
| `0x41ad3c0` | `0x12939a8` | `0x330e00` | 112 | `47 d4 09 ff` |
| `0x41ad9a0` | `0x12939fc` | `0x330e70` | 56 | `63 d4 09 ff` |
| `0x41adc70` | `0x1293a50` | `0x330ea8` | 44 | `47 d4 09 ff` |
| `0x41ade90` | `0x1293aa4` | `0x330ee8` | 80 | `33 d4 09 ff` |
| `0x41ae280` | `0x1293af8` | `0x330f60` | 32 | `57 d4 09 ff` |
| `0x41ae3e0` | `0x1293b48` | `0x330f80` | 88 | `27 d4 09 ff` |
| `0x41ae850` | `0x1293b9c` | `0x331014` | 100 | `67 d4 09 ff` |

## How the prediction was separated from the comparison

1. [bounds.py](bounds.py) uses raygroup43's exterior view with 22 group
   bodies, two additional callers and all their FDEs omitted. `00` and
   `cc` fills must give identical results. The function addresses and
   sizes are known. Exterior FDEs select the CIE and table bounds. This
   stage never opens the `0x330d80..0x3310a0` exception-table interval.
   The flanking records are from `0x41acea0` and `0x41aed60`.
2. [build.py](build.py) joins the existing Rust buffered-writer
   [group implementation](../RE-009-node115-abci-root-node-drop/probe.rs)
   with the [indexed enum helper](../RE-002-node115-elf-root-enums/enums.rs).
   Both helpers use the same slot type. Five [profiles](profiles.json)
   reproduce the eight original templates and all nine adjacent indexed
   helpers in one object per build, in consecutive function families.
   Their exception sections follow the associated text sections.
   All nine exterior helpers uniquely match outside their own relocations.
   Their drop targets, resume calls, raw FDEs and exception tables match
   independently. Mangled order within the two families differs from
   the target. Local symbol ordering is therefore excluded as a predictor.
3. [project.py](project.py) and [external.py](external.py) perform
   redaction independently of the solvers. Only these setup processes
   consult the eight measured FDE references before scoring, solely to
   **skip** the entire addressed compiler-sized table ranges. They export
   only aligned, positive matches for other records. No participating
   LSDA byte, pointer, hole boundary or failed comparison reaches the
   solvers. Prior published results exist. This tests data independence,
   without claiming a human author blind to all earlier project work.
4. [forecast.py](forecast.py) and [place.py](place.py) consume only the
   sealed [bounds](bounds.json) and positive witnesses. They do not open
   the artifact. The final [placements](placements.json) were frozen at
   `39276e4d979f1713957be0f21ef052d220af0b61520e538ff7a7ba70a3568d35`
   before comparing the eight references. [verify.py](verify.py)
   independently repeats both positive scans with the **entire** exception
   section available and without consulting pointer values or redaction
   boundaries for those scans. Both hit lists agree exactly. It then
   rechecks the actual bytes at each witness and at each predicted location.

## What the evidence resolves

The eight Rust tables occupy 580 of 800 available bytes. At four-byte
alignment the [first pass](bounds.json) allows 3,872,894,697 ordered
layouts, counting all ways of sharing the 55 spare units between nine
gaps. Even if every gap is divisible by 20, 75,582 layouts survive.
Packing against either edge predicts zero pointers correctly. No
contiguous placement among the 56 possible starts matches more than three.

One exterior gap between the indexed helpers at `0x41af940` and
`0x41afe70` contains a 20-byte table matching `fields::<10>`, even
though that helper is absent in the adjacent run of nine FDEs. This
counterexample motivated the search for other interleaved tables.

* The [exact compiler fingerprint pass](forecast.json) finds the
  181-byte single-item group template's 20-byte exception record at
  `0x331000`. This alone leaves 692,296,803 ordered layouts. Every
  tested `group::<10..=59>` specialization has a 300-byte function
  and the same 20-byte LSDA in the extended profile. None of those
  exact LSDA bytes is found. The probe bound 59 covers the known
  top-level checkpoint fan-out and does not assert the node's exact
  monomorphizations.
* All extra templates have three call-site rows. A non-landing prefix
  precedes a single eight-byte protected interval, then a non-landing
  tail contains the cleanup. The [additional projection](external.json)
  finds eleven whole 20-byte records with that structure. None is a
  duplicate of a complete table outside the gap. Ten have a final
  call-site end of 317 and a landing at 291, compared with 300 and
  274 in the larger group probes. The shared protected interval
  starts at 196. Their provenance and source-level function names
  remain unknown. They are exclusion witnesses only.
* No witness can occupy even a partially overlapping aligned position
  with any of the eight compiled tables. All 708 tested relative shifts
  across the four candidate patterns have a conflicting byte within
  the overlap. The eleven positive witnesses occupy exactly the
  remaining 220 bytes. The solver allows arbitrary unfilled positions
  in four-byte steps and uses no evidence from missing hits.

The ordering assumption is that the participating LSDAs follow increasing
FDE and text order. Among the 47,997 exterior FDEs sharing this CIE,
there are no ordering reversals in either text or LSDA addresses.
With that assumption exactly one joint placement remains. Removing it
leaves 20 placements, independently enumerated across all 40,320
permutations. Only `0x41ad070` and `0x41ade90` remain unambiguous in
that test. Deleting one witness at a time leaves 1, 6, 21 or 126
layouts. [comparison.json](comparison.json) retains all compatible
permutations, competing contiguous scores, actual bytes and mutation
results. Controls reject 440 wrong aligned pointer values, 256 pointer
bit flips and individual byte changes to all 668 FDE, 64 search-row,
580 participating LSDA and 220 exterior witness bytes.

## Registration and replay

The [overlap audit](overlap.json) finds all 1,312 data bytes in seven
existing ABCI records from `elf-layout-data-w1.json`,
`elf-layout-data-w2.json` and `unwind-eh-frame.json`. It checks inline
and sharded entries in both registries and compares prior source slices
to the new predictions. None of the eleven exterior records has an
established owner from this test. There is no replacement proposal.

Run from the repository root with the pinned #115 file. The recorded
comparison used Python 3.12.14, pyelftools 0.33 and Capstone 5.0.7.

~~~sh
p=research/work-items/RE-009-i3910-grouplsda44
bash "$p/replay.sh"
~~~

To repeat the two independent Linux x86-64 compiler runs, use rustc
1.95.0, LLVM 22.1.2 and pyelftools 0.33. [build.log](build.log) keeps
the five profiles per run. The helper builds use 2 and 16 requested
codegen units and a single CPU. An earlier one-unit ThinLTO attempt
with `--emit=obj` did not retain an object and is excluded. Choose an
available CPU in place of 6 as needed.

~~~sh
d=$(mktemp -d)
nice -n 17 taskset -c 6 bash "$p/build.sh" "$d/objects"
~~~

These commands perform static comparisons and build Rust objects only.
No captured program runs.
