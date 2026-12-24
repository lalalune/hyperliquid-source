# RE-007 #3916 · node #115 · nested-risk-077

Linux AMD64, base 35e1f98ed210f6f29a098700b47c42a10d8479a0.
Offline artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Question and scope

When does clearinghouse caller 0x4473d10 issue either of the two keyed
updates in one loop iteration? The recon child in
src/node115-risk-leverage-update/bin calls leverage_update_l1::anchor().
That probe black-boxes function pointers including update_leverage.
It supplies no production call edge. The [placement packet](../RE-007-node115-part-risk-06-proof/README.md)
already identified 0x4476471. This proof adds the paired dispatch rules,
the distinct missing-row defaults and the overflow rejoins. It adds only
this note, verify.py, offline.log and MANIFEST.sha256.

No seed candidates or catalogue window overlapping the caller on this
base. The FDE index agrees with the three .eh_frame records decoded in
the log. The existing [leverage](../RE-007-node115-risk-leverage-update/README.md)
and [quantity](../RE-004-aggregate-update-115/README.md) objects compare
805/851 and 818/864 raw bytes respectively. All 92 differing offsets
are logged relative to their own bodies, without masking. No new build,
placement, duplicate membership or coverage credit. Coordinator candidate
for behavioral evidence only is the loop inside [0x4473d10,0x44770e5).

## Observations

* At 0x4476185 the iterator call uses temporary output at rsp+0x1b0.
  A null first word exits to 0x4476530. Otherwise the indexed qword
  is saved at rsp+0x20 and +0x228. Direct branch traversal from 0x44761a8
  finds 36 syntactic lookup paths to three tests of RBX. Two address
  forms produce RBX and R12, base + 64*i or base + 72*i + 8.
* With RBX present, the prefix subtracts the absolute signed qword at
  +0x10 from a helper-selected slot. With R12 present it adds the
  corresponding magnitude. Both use 0x3ccaf90 then 0x3f15db0.
  Each signed overflow path calls through 0x64e4ea8 (R_X86_64_RELATIVE
  to 0x4524e40), stores a selected value and resumes dispatch. In
  particular 0x447651a reloads the same dword as 0x4476432 before
  branching to the comparison or directly to argument setup.
* 0x4476471 calls 0x44831a0 exactly when R12 exists and RBX is absent
  or the +4 dwords differ. ECX carries R12's dword. The callee saves
  ECX in EBP and compares/stores at position +0x30.
* Separately the +0x10 qwords are compared with absent sides zeroed.
  Inequality branches backwards to 0x4476150. The call at 0x4476180
  sends the R12 value or zero in RCX to 0x4483500, which saves it in
  R14 and compares/stores at position +0x28. When both calls occur,
  0x4476471 runs first despite its higher address. Both setups use
  RDI from rsp+0x48, RSI pointing to a fresh 16+4 byte copy from
  rsp+0x320, and RDX from rsp+0x20. Both return paths join 0x4476185.

## Interpretation and limits

RBX as old row, R12 as new row, asset, user, leverage and signed size
are inferred from subtract/add direction, argument widths and the two
registered helper reconstructions. Insertion with zero size sends only
leverage. Removal with nonzero size sends only size zero. A sign flip
with unchanged magnitude can still send size. This binds call arguments,
not successful mutations inside either helper.

The verifier follows decoded branch targets with abstract register values
from each applicable dispatch entry. It checks fixed arithmetic and
argument sequences separately. Nine row alternatives per side include
absence, two distinct leverages and four sizes. The 289 cases include
forced overflow edges even when numerically infeasible, each cross-checked
at a second entry. These are branch tests, not runtime frequencies.
Lookup paths are structural, with no claim of feasible combinations.
Assume normal helper returns, stable row inputs and the usual preserved
registers. The signed minimum exits to 0x44766b5 outside this model.
Slot identity, lookup internals, overflow arithmetic equivalence, outer
loop reachability and full caller reconstruction remain open.

## Offline replay

Run from the repository root. The four post-digest one-bit controls
alter leverage equality, the asset slot, the overflow field and size
equality in private input copies. The verifier requires all four to fail.
No captured code runs.

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-nested-risk-077-proof
python3 "$p/verify.py" >work/077repeat
cmp "$p/offline.log" work/077repeat
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```
