# RE-005 #3912 · Outlined OutcomeSettlement comparison at 0x4d3cb30

Component `action-wire`. Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Probe source pinned via git archive to `57a0c00641` (before the name pair change at `f4f05072e6`). Neither node nor probe executed.

## Evidence

Why is the [vote ordering probe](../RE-001-node115-alt-vote-ordering/)
405 bytes too large at 0x4d3cf40? The 2,125-byte comparator at 0x4ed3fb0
has no call corresponding to 0x4d3d12b. At that site the 1,720-byte
version calls a 381-byte function that reads both first arguments at
+0x90 and has six memcmp sites. This agrees with the probe's
OutcomeSettlement layout of an index and six string values. The Rust
names are inferences. The probe [build](build.sh) retains an additional
function pointer in keep(), using the existing derived implementation.

```rust
black_box(<action::OutcomeSettlement as Ord>::cmp as *const ());
```

No comparison code changed. Two clean builds now keep that method
out of line and reproduce all three complete .text FDEs. This is a
code-generation condition. The historical source remains unknown.

| Start | End exclusive | Inferred method | Object raw | Placed | Fields |
| --- | --- | --- | ---: | ---: | ---: |
| 0x4d3cb30 | 0x4d3ccad | OutcomeSettlement::cmp | 357 | 381 | 6 |
| 0x4d3cf40 | 0x4d3d5f8 | OutcomeDeployOperation::cmp | 1,638 | 1,720 | 22 |
| 0x4d3d990 | 0x4d3dbbe | ValidatorL1VoteAction::cmp | 518 | 558 | 10 |

The validator caller reaches the outcome comparator with the field at
+0x187. The outcome comparator's field at +0x1ec reaches the settlement
comparator. The enclosing VoteGlobalAction comparator also calls the
outcome comparator at 0x4d3be0e. Only the first two rows add coverage
(2,101 bytes). The third replaces the previous relocation-qualified
window, retaining its prior candidate. No other copy receives credit.

## Implementation and comparison

[census.py](census.py) uses the original ELF reader and the adjacent
[vote placement packet](../RE-005-vote-compare-4d3ae00/) for compiler
records, frame comparisons, and switch-table searches. It lowers the
local object scan threshold to include the 94-byte TemplateInstance
helper. The two locked builds use release ThinLTO, overflow checks,
v0 symbols and save-temps. [census.json](census.json) records the
unplaced compiler bodies, every relocation, helper candidates, peer
calls, frame programs, predicted destinations and hashes.
[bodies.bin](bodies.bin) holds the three linked comparisons.

The addresses and choices below were explored with disassembly.
All predictions are recomputed with all three measured functions
overwritten simultaneously with 00 and again with ff. Each field is
four bytes, initially zero, addend -4. Compute destination minus next PC.
There is no comparison mask after placement.

* Dynamic import memcmp in .got gives 0x64dfb50. The 13- and 7-cell
  switches match the compiled relative arm offsets uniquely at
  0x9132e8 and 0x91331c. The direct settlement and outcome calls bind
  by compiler symbol to the two new FDE starts.
* Compare helper bodies against complete lane FDEs, including their
  exception tables and consistent operand resolution. For Template
  (0x4d3cd70), OutcomeArgs (0x4d3dbc0) and slice chaining (0x4c35340)
  take the nearest matching instance to the outcome comparator. For
  TemplateInstance use the instance nearest the slice chaining function,
  0x4c297d0. The instance nearest the caller (0x4e18e00) fails.
  These proximity rules are layout inferences.
* The other outcome bodies at 0x4ed3fb0 and 0x4fb6730 are checked
  against the original probe. For both the text-map comparator and
  settlement iterator, demand unanimous destinations by compiler
  symbol across these two peers. The map at 0x4e03330 matches the
  rebuilt helper outside relocations. The iterator at 0x51c8e40 is
  1,914 bytes and the build produces 1,850. Only its destination
  is predicted. No body comparison credit for it.

[Offline results](offline.log) give three raw matches, zero normalized-only
or unmatched in the selected three. The CIE and FDE instruction streams
including padding match with no LSDA. Frame addresses and pointers
are excluded. Controls reject bit flips at both endpoints and every
field, one-byte truncation and extension, and alternative matching
helper placements. The equality comparator at 0x4e0a200 remains
1,093 bytes versus 1,192 built. Next isolate its outlined calls and
the iterator mismatch. Recursive linkage, whole-ELF identity and
the full component denominator remain open. No gate change.

## Reproduce

From the repository root, Linux x86-64, Rust 1.95.0, Python 3.12 and
GNU binutils 2.42, using fresh directories.

```sh
d=research/work-items/RE-005-settlement-4d3cf40
bash "$d/build.sh" work/deploy5-a
bash "$d/build.sh" work/deploy5-b
python3 -B "$d/census.py" --builds work/deploy5-a work/deploy5-b
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4d3cb30 --stop-address=0x4d3ccad artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4d3cf40 --stop-address=0x4d3d5f8 artifacts/node/115/hl-node
```

Append `--write --register` to the two-build comparison to regenerate.
It checks global overlaps, runs register_census_delta against the
action-wire shard in scratch space, then uses byte_windows_io for the
existing caller and pins. Run `make catalogue` afterwards.
