# RE-009 #3910 · Placing the archive projection and row cleanup copies

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. The question is whether the call destinations and
exception data of six recorded Storage dependencies can be predicted while
withholding all six functions and their exception records together.

## Results

All 117 four-byte text fields place. The compiler objects match 3,232 of
3,653 bytes before placement, all 3,185 bytes outside fields, and 3,653 of
3,653 afterwards. The table gives raw text matches, placed text matches,
field counts, and placed FDE and LSDA sizes. Addresses are ELF VAs.

| Start | Existing dependency | Raw | Placed | Fields | FDE | LSDA |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| [0x231bc30](../RE-009-i3910-archive-projection/) | rust-alloc | 470 | 514 | 12 | 80 | 52 |
| [0x18a49a0](../RE-009-i3910-archive-row-drop/) | rust-core | 611 | 696 | 24 | 96 | 92 |
| [0x26b51d0](../RE-009-i3910-archive-pair-drop/) | rust-core | 602 | 696 | 24 | 96 | 92 |
| [0x2781840](../RE-009-i3910-archive-row-drop/) | rust-core | 605 | 696 | 24 | 96 | 92 |
| [0x57e3180](../RE-009-i3910-archive-row-release/) | rust-core | 550 | 620 | 22 | 84 | 80 |
| [0x5b4df60](../RE-009-i3910-archive-system-drop/) | rust-alloc | 394 | 431 | 11 | 80 | 48 |

[records.json](records.json) gives individual results, witness addresses,
rejected alternatives, source offsets in [placed.bin](placed.bin) and
[unwind.bin](unwind.bin), and hashes. There are no residual byte masks.
The previous candidates stay attached to the same IDs. The previous
row and pair results used already linked fields, hence their higher
initial counts. [baseline.log](baseline.log) checks every original source
hash, dependency, relocation position and type, and all non-field bytes.

## Compiler inputs and the blind comparison

[probe.rs](probe.rs) specializes `Vec::from_iter` for the mapped owning
iterator over `(u64, CheckedArchiveRow)`. The projection discards the height
and moves 992 bytes from each 1,000-byte pair. The probe retains concrete
users of the row, pair, iterator and map specializations. The pair harness
locks bytes 1.11.1. Three codegen units produce the matching projection.
Eight units produce 350/514 raw and 119 differences outside their own 12
fields. That negative remains useful because it supplies the competing
BlockBody specialization for the same 696-byte row.

[extract.py](extract.py) takes complete compiler function sections, ELF
relocations, CIEs, FDEs and exception tables. It follows full symbol
identities across codegen units before removing hash suffixes. The writer
uses the existing [row harness](../RE-011-evm-archive-row-drop-230e6e0/).
The system vector comes from a separate native archive-block build using
the [join probe](../RE-009-node115-archive-joins/). Six additional helper
shapes use only unplaced object bytes and field offsets of the previous
row-release and system-drop models. [objects.json](objects.json) contains
the complete placement inputs from these builds.

[layout.py](layout.py) verifies the target digest and obtains FDE pointers
from the unwind search index. It constructs the search text by concatenating
outside fragments around six replacement ranges. Twelve additional ranges
cover the six frames and six exception tables. The guarded reader rejects
overlaps with any of those data ranges. [verify.py](verify.py) repeats
placement with both 0xcc and 0x00 text fills, recomputes the exception
boundaries under the same guards and requires equal predictions. Only then
does it compare the hidden bytes. [baseline.py](baseline.py) runs separately
after placement, so earlier recorded target operands are unnecessary.

## Evidence for helper choice

[bindings.py](bindings.py) surveys complete indexed FDE extents for the
compiler shapes. It also counts all E8/E9 and RIP-relative LEA candidates in
the outside text plus matching dynamic relocation addends. This conservative
scan includes instruction-like byte sequences. Controls include the scan
calls at 0x26984c4 and 0x26984f8, the LEA at 0x2b3de72, and the pointer at
0x6449510 to 0x2b2be60. The retained-use assumption is that a helper with
no surviving reference in this survey can be associated with a hidden
caller. Other ways of materializing references could escape the survey.

* **Projection.** One 194-byte owning iterator at 0x28262a0 and one
  190-byte guard at 0x2304b90 match their shapes. Neither has a surviving
  reference. The iterator calls the same row at +0x40 and +0x8f as another
  iterator at 0x2827640. Both independently select 0x2781840. The guard
  calls a 555-byte release at 0x230e6e0. Its second shape match, 0x5b222f0,
  uses a different system vector and a 520-byte receipt release.
* **Rows and pair.** The search includes 15 matching 446-byte block
  releases, five 429-byte copies and two 451-byte copies. The +0x188
  instruction in each relevant block cleanup calls a 208-byte header
  vector. Exactly one interval between a block and that vector contains
  each row or pair. The predicted siblings are the unique map inside
  that interval, the first compatible receipt wrapper following the map,
  and the first compatible system wrapper following the header vector.
  Seven other callers check all 21 sibling choices. The receipt wrapper
  follows the system wrapper in 0x5601e50, disproving a stricter ordering.
  The 520-byte alternate above lies outside the two tested receipt layouts.
  The local ordering is an inference specific to these specializations.
* **External checks.** The decoder at 0x1968f20 references the first row
  and its three siblings. Two disjoint uses each confirm the pair receipt
  and system wrappers. The writer's block comes from two branches of
  0x57db540. The callback at 0x51c4ee0 independently selects the receipt
  and system walkers at 0x5b4c8f0 and 0x5b4df60. Calls from each map
  identify the associated tree and slice helpers. The sets without
  surviving uses agree with the predicted assignments.
* **System vector.** Four 279-byte item releases fit. Exactly one,
  0x5b20f70, has no outside use. Independently, only that copy uses
  the same log cleanup as the receipt reached from 0x51c4ee0 via the
  receipt walker. Its three calls give the transaction, optional field
  and log at 0x5b1ccc0, 0x5b244d0 and 0x5b1cfa0. The optional field
  also calls that log. Substituting any other item changes four bytes.
* **Runtime.** Five complete independently placed dependency bodies
  each occur once in the disjoint text. Unique RELATIVE entries give
  their slots. The dynamic symbol table identifies memmove and the
  jump slot for `_Unwind_Resume`. The corresponding PLT stub is unique.
  Every text field uses S + A − P with addend −4. Capstone verifies
  every direct call and RIP-relative displacement in each placed body.

## Exceptions and controls

Each immediately preceding and following indexed FDE points to the same
CIE at 0x103d604. Frame placements use the preceding length, the following
start and the compiler extent. The following exception table bounds the
end of each LSDA. Walking negative filters and four-byte alignment from
the preceding LSDA predicts its start independently. Two intermediate
tables at 0x3f6350 and 0x3f6368 precede the vector LSDA.

All 532 FDE bytes agree after placing the CIE back-reference, function and
LSDA displacements. All 456 LSDA bytes agree directly. The parser checks
67 call-site records and nonzero landing pads against instruction starts.
The 32-byte shared CIE matches after placing the personality cell at
0x64efa28. It receives no new credit. The replay rejects one bit flip per
byte, one-byte truncations, shifted starts, every displacement shifted by
one, wrong sibling groups and the wrong projection row.

## Limits

The selected helpers are supported per call site. A single simultaneous
link of the models remains open. The three-unit projection emits one row
symbol in both the guard and iterator, whereas the two observed callees
have different lengths. Its row selects a 451-byte block helper, while
the pair and the eight-unit alternate supply the needed 446-byte shape.
The writer harness also differs from the measured block, receipt and
system walker extents. Those helpers have separate shape witnesses.

The projection's indirect R12 call is fed from memmove. The other five
functions dispatch through a payload table at +32. Four compatible
[bytes tables](../RE-009-i3910-archive-row-release/) have distinct drop
methods. The runtime instance is unknown. The packet does not establish
original type names, transitive code identity, full Storage coverage or
a node build. No new first-party functions or progress gates are claimed.

## Reproduce

Use Linux x86-64, rustc 1.95.0 (59807616e), LLVM 22.1.2, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. Run at the repository root. Only
static analysis and compiler tools run. Never execute the link fixtures.

```sh
set -eu
p=research/work-items/RE-009-i3910-row-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
python3 -B "$p/baseline.py" | cmp - "$p/baseline.log"
```

For the compiler replay, use cached locked dependencies and the
`native-target`, `tokio` and `lib` outputs of the
[point reader build](../RE-009-i3910-point-placement/rebuild.sh).
That preparation uses empty native link archives. The two scripts below
compile fresh archive and join code. The native dependencies can be reused.

```sh
p=research/work-items/RE-009-i3910-row-link
bash research/work-items/RE-009-i3910-point-placement/rebuild.sh work/point-inputs
POINT_DEPS="$PWD/work/point-inputs" bash "$p/rebuild.sh" work/row-link
python3 -B "$p/extract.py" work/row-link
```

[build.log](build.log) records selected compiler output and object hashes
from base 7f21f18d2f99514a8d8d5c84635931ecb883bada. An earlier attempt
to build the system vector through the archive-value-ownership manifest
stopped because its offline cache lacked jiff 1.1.0. The successful
[system.sh](system.sh) build reused the prepared native dependencies
on a second Linux host. [system.log](system.log) verifies that its whole
object is identical to the earlier point-reader build. The projection
and writer ran on the first host. [offline.log](offline.log) is the
actual comparison of the resulting inputs, repeated in the integration
checkout. Recompilation may move a CIE within an object. Extraction checks
the referenced CIE and permits only its local distance to vary. The
stored raw records retain those distances. Initial capture used
`--record` on extraction and comparison, followed by read-only replay.

