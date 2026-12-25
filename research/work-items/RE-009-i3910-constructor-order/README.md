# RE-009 · #3910 · Which archive route does each constructor edge own?

Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The existing 326-byte window starts at 0x5b57a00. This packet proposes no
new window, registry edit or completion credit.

**Two release operands have a within-binary placement inference. The two
opening operands remain unresolved.** The [point-placement experiment](../RE-009-i3910-point-placement/)
left four PLT32 fields at zero. Using its nine other placements unchanged,
the [typed projection](typed.rs) gives the following results.

| Constructor field | Compiler role | Result while the group is hidden |
|---|---|---|
| +0x27 | open transactions | one of 0x57c58d0 and 0x57c6110 |
| +0x3c | open block numbers | the other member |
| +0x118 | release block numbers | 0x5b27940 by the writer test below |
| +0x127 | release transactions | 0x5b0d4b0 by exclusion |

[Inferred bytes](inferred.hex) start at decoded offset zero. They agree
at 318 of 326 positions, up from 310 with the earlier placements and 280
raw. The eight bytes in [the two remaining fields](remaining.json) stay
zero. All four fields are R_X86_64_PLT32 with addend −4. The only new
arithmetic writes S − 4 − P into +0x118 and +0x127. The original group,
its instructions and its exception data are unchanged.

## Independent calls outside the constructor

[Survey](survey.py) receives a copy with all 326 bytes replaced by zero or
0xcc. Its read method also refuses the range. Both predictions agree.
Of 135,313 indexed starts, six routers and 31 releases have the compiler
extents, matching nonfield bytes, CFI instructions and exception tables.
The code checks FDE start PCs, references to CIEs and LSDAs, and all
tree widths from the ten 849-byte tree drops. The counter at +89 uses
the displacement 10 + 11 × width.

The call at 0x51d04e1 with kind 23 fixes the blocks router. Both other
archive routers match all 37 external references of one another. They
differ from blocks only at the tree edge. The separate 194-byte cleanup
at 0x5b0de90 calls the same writer drop at +0x30 and +0x90, fixing
0x5b1f1c0. Three releases use that writer. Only one uses the 32-byte
blocks tree. The other two have identical code and eight destinations
when placed at one address.

The [original common-offset test](PRIORS.md) failed. A subsequent
[writer test](HYPOTHESIS.md) uses other owners in this same ELF. The
survey searches every E8/E9 in the remaining text and decodes the
complete caller FDEs. There are 56 confirmed calls to the 28 other
releases. Each can be classified by its actual receiver. Five 288-byte
owners release the first route inline. Both paths call the second route
at +248 and blocks at +496. The first route's writer and the +744 receipts
tail agree with the writer in each of those two callees.

| Archive owner | +496 release | Shared writer | +248 release |
|---|---|---|---|
| 0x2abe9e0 | 0x2a937e0 | 0x2ab4880 | 0x2ac6550 |
| 0x2ca2550 | 0x2c82540 | 0x2c9a120 | 0x2ca8dc0 |
| 0x51c7130 | 0x51aefa0 | 0x51c3960 | 0x51c8060 |
| 0x563cfb0 | 0x5620f90 | 0x5635ef0 | 0x5641b60 |
| 0x5a544e0 | 0x5a3a690 | 0x5a4d200 | 0x5a59f10 |

Every +248 release lies above its own writer. All 23 other releases lie
below theirs, including the eight +0x908 state-layout releases using the
same width. Leaving each of eight entire writer groups out in turn gives
28 correct classifications. The sign also agrees separately in the
13 cases with width 48, the six with tree address 0x524a160 and the 14
with 360-byte writers. In the excluded ninth group, blocks satisfies
the negative test. One candidate passes the positive test.

This rule is an empirical inference specific to #115. The addresses
were public before the experiment. The inputs to prediction omit the
group, but the study is retrospective and the writer groups share code.
The evidence does not prove the original compiler's general ordering
rule. Without the within-binary inference the earlier 310-byte result
still applies. [Records](records.json) retain all witnesses and all
four permutations. Two survive the writer test. Only after they are
fixed does [verification](verify.py) compare against the original
group. Agreement of one permutation supplies no evidence for choosing
the opening order.

## Typed Rust and ordering controls

The model uses the [archive row keys and value roles](../RE-009-i3910-storage-dec24-row-writes/),
the [router](../RE-009-i3910-shard-placement/) and the
[three-variant writer layout](../RE-009-i3910-route-release-shape/).
Place, Block and the EVM types are layout witnesses. A zero-size marker
on Rows keeps the value type in each pending tree. Computing pending
before the literal while declaring table, writer and pending in drop
order gives six distinct 1,056-byte router sections, six 153-byte
release sections and the 326-byte constructor in one ordinary build.
Their code, RELA sites, kinds, addends, CFI and LSDA agree with the
earlier compiler shapes. The two RPC trees have separate relocation
symbols that alias the same final address. Removing the marker retains
13 definitions through ThinLTO import, then leaves nine after the pass
manager. Disabling merging is only a control. Direct initialization
gives 1,053-byte routers. Declaring pending first gives 147-byte drops.

[Capture](capture.py) labels roles through ordinary static Rust function
pointers, the corresponding ET_REL data relocations and the linked
RELATIVE addends. It checks those independently against each compiler
constructor edge. The [first](builds.json), [repeat](repeat.json)
and [clean rebuild](proof.json) captures intern exact symbols and code shapes by zero-based index.
Each section tuple contains its shape index, original FDE CIE distance
and symbol indices in field order. The code records all frame bytes
including four extra padding bytes in one isolated RPC frame.

[Sixteen variants](variants.py) in each build test retained root order,
legacy and v0 symbols, erasure, separate RPC/EVM roots, a fixed metadata
string and a nominal type spelling. The selected function order agrees
from LLVM definitions to object sections to link addresses. Reversing
the root declarations and references preserves that order. Rebuilding
in a different scratch tree reverses the two legacy opening symbols
while retaining all six byte shapes. The two legacy drop symbols reverse
if Place is renamed to the observed serialization label EvmTxLookup.
No tested combined build satisfies both the blocks-anchored spacing and
the independent EVM order and spacing. The isolated RPC build in the
third tree meets the archive spacing alone. Its isolated EVM counterpart
orders storage, contracts, accounts. The disjoint EVM selectors 26, 27
and 28 at 0x38c2690 sort by destination as 27, 26 and 28. No release build
has the required spacing. No source names or hashes are selected by fit.

## Reproduction

Run from repository root with Python 3, pyelftools 0.33 and Capstone
5.0.7. Rebuilding also requires Linux x86-64 Rust 1.95.0, its llvm-tools
component, a C toolchain and the offline dependencies. The existing
router probe generates a scratch tree. Cargo resolves its copied lock
offline to account for the vendored shlex 1.3.0 dependency of node115-db.
The recipe pins the resulting lock digest before the locked build.
No tracked lockfile changes. The [15 inputs](inputs.sha256) include
the point-placement and shard-placement packets in this change.
The source checkout was 1a44c5446b56342ae2f52e78b93bf332fdf78dd0.

```sh
p=research/work-items/RE-009-i3910-constructor-order
mkdir -p work
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256"
python3 -B "$p/verify.py" >work/constructor-order-check.log
cmp work/constructor-order-check.log "$p/offline.log"
bash "$p/rebuild.sh" work/constructor-order-build
```

[Build log](build.log), [comparison log](comparison.log) and
[offline results](offline.log) retain the checks. The first scratch
transfer omitted limited_display.rs. Restoring that source allowed the
offline dependency build to continue.
An initial byte comparison of the two capture files failed at the first
different legacy name. The final check preserves the raw names, addresses
and order in each capture and compares the path-independent shapes using
[model.py](model.py). Controls reject a changed sibling call, wrong
receiver labels, wrong trees, a missing or tied candidate, swapped
compiler symbols, shifted fields and changes at every nonmasked position.
No linked fixture, captured node or visor was executed. No helper,
dynamic behavior, original naming or whole-ELF claim is made.
