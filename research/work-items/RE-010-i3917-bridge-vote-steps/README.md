# RE-010 #3917 · Which tree steps do the five bridge vote paths use?

Bridge, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 99ca2fd252. All addresses are ELF VAs. Static only. No gate change.

## Evidence

The [epoch](../RE-010-i3917-bridge-epoch-counts/),
[withdrawal and deposit](../RE-010-i3917-bridge-outstanding-counts/) and
[finalized](../RE-010-i3917-bridge-finalized-count/) builds each reached
five-byte adapters with iterator callees 32 bytes shorter than the node.
Here the same tracker definitions in the [linked decision model](../RE-010-i3917-bridge-linked-decisions/)
with two codegen units give complete steps inside tree_next. Each pair of
calls from an inner loop and every shared destination must agree in one ELF.
No candidate is selected by comparing it to a list of same-sized functions.

| Tracker | Sum | Outer step | Inner step | Quorum | Empty key step |
|---|---|---|---|---|---|
| 0x368acd0 | 0x43523d0 | 0x37c5300 | 0x37ccf90 | 0x3686d90 | 0x37c6450 |
| 0x368c5b0 | 0x4351f60 | 0x37c5300 | 0x37c8780 | 0x36872c0 | 0x37c9b00 |
| 0x368d380 | 0x4352bd0 | 0x37c7af0 | 0x37ccf90 | 0x3687710 | none |
| 0x368b9d0 | 0x4352850 | 0x37ca060 | 0x37c7030 | 0x36872c0 | 0x37c9b00 |
| 0x368e2e0 | 0x4353290 | 0x37ca060 | 0x37c7030 | 0x3686d90 | 0x37c6450 |

The quorum branches also constrain three voter steps. The model folds
the outer set operation into the quorum caller. The node has another call
level. We follow the order of the vector collections in the candidate and
both calls to each step. This correspondence is an inference. In particular
0x37c5530 and 0x37c5300 have the same layout despite different callers.

| Quorum | Set | Vector | Step |
|---|---|---|---|
| 0x3686d90 | 0x451e6e0 | 0x3daacf0 | 0x37c5530 |
| 0x36872c0 and 0x3687710 | 0x451d640 | 0x3dd9f10 | 0x37c9490 |
| 0x3687710 | 0x451f3b0 | 0x3db3ff0 | 0x37c5980 |

On the uninhabited path the wide and narrow steps reach 0x35c1c20
and 0x35c1cf0 respectively. Both then call 0x34affe0. With a local empty
enum this last function passes 51 to panic_nounwind. Moving the same
declaration to [policy.rs](policy.rs) gives 71 and matches the complete
diagnostic at 0x797d20. The module name comes from that literal and the
[earlier object comparison](../RE-005-node115-bridge-request-mutation/withdrawal-into-kv/).
No original crate boundary is inferred from the experiment.

## Implementation and comparison

[steps.json](steps.json) records the direct call sites, both complete bodies,
FDE bounds and bytes, CIEs, LSDA call-site tables, compiler .rela.text
fields and decoded destinations. [steps.py](steps.py) checks five tracker
roots, both quorum calls per tracker and all step references. The deposit
probe has four inner calls against two in the node. All four reach one
step. No parent comparison credit is included.

Of 14 physical FDEs, both leaf walkers match raw (364 bytes). Twelve match
only outside compiler relocations. Across these physical ranges 5705/5898
bytes match raw and 5698/5698 outside 50 four-byte fields. Layout hashes
zero only those fields. The second twin pair is 0x37c8780 and 0x37ccf90.
There are 12 distinct layouts. Existing dependency and bridge measurements
overlap these results. No windows added or placed operands used.

The two unwrap Locations agree on navigate.rs at 534:47 and 161:36.
The GOT slots 0x64df830 and 0x64e1f18 resolve to 0x1680c10 and 0x1680c90.
Every step with an LSDA has two call-site ranges. The protected call
reaches the unwrap slot and its landing pad is the final UD2. Frame
comparisons check CIE, initial PC, LSDA and personality links separately
before comparing the remaining bytes. The node personality slot 0x64efa28
resolves to 0x5cad7b0. The two leaf walkers and diagnostic have no LSDA.
All single-byte flips, truncated bodies, omitted fields and shifted
destinations on either side are rejected on both builds.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0 (59807616e). Two fresh locked
offline release builds each compile both policy cases with ThinLTO,
overflow checks, two codegen units for the binary and --emit-relocs.
The probes are never executed. Use --write to regenerate steps.json.

~~~sh
p=research/work-items/RE-010-i3917-bridge-vote-steps
mkdir -p work
python3 -B "$p/steps.py" >work/bridge-steps.log
cmp work/bridge-steps.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
~~~

## Limits

This resolves the step and unwind comparisons in one linked probe.
All five sums and all three quorum callers differ in size in this build.
The vector at 0x3dd9f10 measures 784 vs 800 bytes. Equal lengths at
0x3daacf0 and 0x3db3ff0 alone give no credit. The surrounding Rust types,
runtime panic bodies, personality implementation, other data and vtables,
integrated linkage and bridge denominator remain open. Next test whether
the first allocation and vector reserve paths explain the collector gaps.
