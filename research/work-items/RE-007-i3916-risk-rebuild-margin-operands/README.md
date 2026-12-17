# RE-007 #3916: rebuild maintenance/backstop address operands

Component `risk`; Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference checkout after authorized main fast-forward: `1ea8993f74015a72e62f4db038bac89fd5754044`.

Static analysis only: no captured instructions executed or emulated.
New MIT comparison code reuses the existing independently authored Rust in
`src/clearinghouse`; no source, registry, gate, or prior packet is changed.

## Question and overlap

The existing `RE-007-node115-margin-consumers` packet establishes the two
arithmetic bodies but leaves all 20 compiler RELA operands unplaced. The
current `research/byte-windows/fp-risk.json` still references that unplaced
source. This packet measures the missing address placement, not new arithmetic
or new function coverage. `research/catalogue/seed-candidates.json` has zero
seeds and explicitly directs readers to authenticated FDEs and work items.
The shared range helper remains unmatched; experimental range rewrites were
reverted, and no implementation improvement is claimed for them.

## Results

All ranges are original ELF VAs, end exclusive; file offsets are VA minus
`0x1000`. Actual target FDE records and source symbol/FDE checks are retained
in `comparison.json`.

| Body | Complete FDE | Unplaced raw | Witnessed placement raw | Including inferred placement |
| --- | --- | ---: | ---: | ---: |
| Backstop | `0x38b5300..0x38b54a9` | 382/425 | 417/425 | 425/425 |
| Maintenance | `0x38b54b0..0x38b55f3` | 288/323 | 319/323 | 323/323 |

**17/20 operands are supported by disjoint instruction witnesses.** Their
placement improves raw equality from 670 to **736/748 bytes**, with only
three four-byte Location fields unresolved. Conditional on the declared
Location-pool inference below, all **748/748 bytes** agree with no masks.
There are two identical clean compiler builds, 26 rejected operand/extent/
opcode/load-address controls, four rejected alternate-pool controls, and
exact recovery of each original compiler body by undoing its relocations.
`placed.hex` contains only relocated compiler output, not copied target bytes.

## Observations and inference

The complete disjoint comparison fold `0x37c1b60..0x37c1d41` supplies the
range destination at call `0x37c1c31` and Location references at
`0x37c1d16`, `0x37c1d23`, and `0x37c1d32`. These establish the range helper
`0x3cd80d0`, the alloc navigation records at `0x646ec08`/`0x646ec20`, and
margin_table.rs 145:105 at `0x646e368`. Full-path suffix, line, and column
checks independently validate the Location contents through actual RELATIVE
relocations. Duplicate navigation Locations exist; the disjoint fold selects
the observed copies rather than assuming a unique suffix match.

The position dispatcher FDE `0x448b800..0x448b967` supplies the unwrap and
report GOT slots from calls at `0x448b92f` and `0x448b959`. ELF RELATIVE
entries resolve these to `0x1680c10` and `0x4524e40`, both actual FDE starts.
The source relocation symbols are checked before mapping them to those roles.

**Inference, not established linker identity:** impl_ntl.rs 26:1 has three
matching Location records: `0x646e398`, `0x648ba68`, `0x6493598`.
There is no disjoint text witness to the first copy. The replay chooses the
unique candidate nearest the independently witnessed margin-table Location,
without reading either scored body. This selects `0x646e398`. Only after
freezing every placement does the comparator read the scored bodies. Both
other candidates fail for both bodies. This supports the placement hypothesis
but does not prove that proximity is the original linker's selection rule.
The conservative result deliberately leaves these three fields masked.

The patch operation is the normal ELF expression `S + A - P` for PC32/PLT32,
and `G + A - P` for GOTPCREL, with compiler-recorded addend -4 and width 4.
It requires zero-filled source fields and does not copy any target operand.
The reader rejects scored-body reads during binding/placement. The complete
witness FDEs are decoded with Capstone, including instruction-boundary checks.
`comparison.json` retains original witness bytes, all source relocation symbols,
raw differences, binding candidates, FDEs, hashes, and limitations.

## Reproduce and verification

From the assigned repository, Linux x86-64, rustc 1.95.0
(`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2), Python 3.12.3,
GNU binutils 2.42; Capstone version is pinned in the output. No Cargo or
network dependencies are fetched. Builds are sequential, below two jobs.

```sh
P=research/work-items/RE-007-i3916-risk-rebuild-margin-operands
python3 "$P/verify.py"
rustc +1.95.0 --edition=2021 --test -C overflow-checks=on \
  "$P/probe.rs" -o work/worker24-margin-tests
work/worker24-margin-tests position_summary::tests
make doctor verify > work/worker24-doctor-verify.log 2>&1
make reproduce > work/worker24-reproduce.log 2>&1
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The six existing reconstruction tests cover all five position modes, tier
boundaries and wraps, internal tree separators, signed endpoints, wide
unsigned division, single-rounding backstop arithmetic, saturation, and invalid
products. These tests execute only the reconstruction; they do not establish
differential runtime equivalence. See `validation.txt` for exact outcomes and
repository/network limitations. The broader suite and catalogue are coordinator
owned.

## Remaining gaps

This adds no denominator, gate, or full-component identity claim. The
range helper, saturation reporter/logging implementation, panic bodies,
helper-internal relocations, application-data identity, exception metadata,
and whole-ELF linking remain open. The local reporter writes stderr and is
not a reconstruction of the target logging backend. Source Locations are
mapped by established semantic roles; original source paths/line layouts are
not reproduced. Next establish independent provenance for the three quantity
Location operands, or recover the complete 450-byte range helper. The
conditional raw-equal bodies must not be credited as full helper closure.
