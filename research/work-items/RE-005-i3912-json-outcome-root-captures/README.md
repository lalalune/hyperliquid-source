# RE-005 #3912 · OutcomeDeployOperation JSON root 0x44bd910: near miss localized

Action-wire on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison only. Nothing captured was executed. **No window is registered here. This packet localizes a near miss; it does not match.**

## Function

0x44bd910..0x44be096 (1,926 B, one FDE) is
`<OutcomeDeployOperation as Deserialize>::deserialize::<&mut serde_json::Deserializer<StrRead>>`.
serde_json `deserialize_enum` and the derived `visit_enum` are inlined. Observed: it calls the ten readers of
[RE-005-i3912-json-outcome-readers](../RE-005-i3912-json-outcome-readers/). That packet names this function `ROOT` in check.py but does not register it.
The variant strings start at 0x7d2d26 (`RegisterTokensAndOutcome...`). #115 callers: 0x4730389 and 0x4730936.
Owner: action-wire (type), dependency vendored-crates (serde_json generic code).

## Observations (offline.log)

The [vote-register](../RE-005-i3912-json-vote-register/) build in `candidate` mode is the same build the outcome-readers packet uses.
It produces this function at 2,005 B against 1,926 B. The structural ratio is 0.491: mnemonics and operands after masking jump
targets and addresses, compared with difflib. The size stays the same in the other four modes of that build.sh
(required, plain, wrapped, profile) and at bin `-Ccodegen-units` 3, 4, 5, 6, 8, 12, 24 and 32. At 1 and 2 units the function is
inlined into its caller. Those sweeps are notes-level: their outputs are not in offline.log.

The visible difference: #115 calls memcpy 4 times and the build 5 times. In the build, the `ret` and `value` of
`deserialize_enum` occupy two 0xb0-byte slots. On the trailing-brace error path the value is copied back before
`drop_in_place::<OutcomeDeployOperation>`. #115 drops the value in place ([rsp+0xb8]). Register assignment and frame offsets
differ downstream of that.

## Cause (diagnostic, not a recipe)

In the build ThinLTO output (`thin-lto-after-pm.bc` of the unit holding the root), the definition of
`drop_in_place::<OutcomeDeployOperation>` has no `captures(none)` on its argument. That definition calls copies of the
`RegisterTemplateArgs` and `UnvalidatedNamedOutcomeTemplateInstance` drop glue that belong to another unit (`.llvm.<other hash>` suffix).
They are only declared, without attributes. Later notes-level checks (not in offline.log) refine the mechanism: running
`opt -passes=function-attrs` on the after-import module infers `captures(none)` on the drop, and the ThinLTO backend
pipeline alone never adds it. So the attribute has to come from the pre-link optimisation of the unit. Replaying
`thinlto-pre-link<O3>` on the unit `no-opt.bc` shows the drop body at function-attrs time still calling
`<Vec<T> as Drop>::drop` (5 instances) and `<RawVec<T> as Drop>::drop` (5 instances), which are external there. `-Zprint-mono-items` (mono.sh, bin only, RUSTC_BOOTSTRAP as a diagnostic) places the root in
cgu.09, `<Vec<T> as Drop>::drop` for both element types in cgu.14 and `<RawVec<T> as Drop>::drop` in cgu.11.

diag.sh takes that unit `thin-lto-after-import.bc`. It adds `captures(none)` to the drop definition argument and nothing else, then
reruns `opt -passes=thinlto<O3>` and `llc -O3 -relocation-model=pic` from the 1.95.0 toolchain on both the edited and
unedited module:

| Body | Bytes | Structural vs #115 | memcpy |
|---|---:|---:|---:|
| #115 0x44bd910 | 1,926 | - | 4 |
| build (rustc) | 2,005 | 0.491 | 5 |
| control (unedited module, our opt/llc) | 2,001 | 0.487 | 5 |
| `captures(none)` added | 1,922 | 0.997 | 4 |

The remaining difference is one `jmp`/`ud2` tail, which our hand-run llc flags do not reproduce (rustc own flags give 2,005
rather than 2,001 on the control). The edit removes 79 B, the same as the gap from 2,005 to 1,926. Inference: in #115 the drop
glue reached from this deserializer was attribute-inferable in its unit. The #115 drop at 0x44e35c0 is the 789-B shape and calls
the out-of-line `Vec` drop 0x44de9c0 (element size 0x98) nearby. That fits `Vec` drop being in the deserializer unit.

## Unknowns and next step

- The source-level arrangement that puts the `alloc::vec` `Drop` instances in the root unit is not found. Company users
  (up to 24 extra `Vec<[u8; N]>` functions in the bin) and the unit counts above did not move them.
- Notes-level cgusim run on a cargo copy of this bin (exact against rustc, 6414/6414 items) found no unit count (2 to 40)
  and no single-unit size change that puts the root, the `Vec` drops and the `RawVec` drops in one unit. At 12 units the
  `Vec` drops share the root unit and the body is still 2,005 B.
- Next: a design where `alloc::vec` and `alloc::raw_vec` items for these element types are defined in the root unit before LTO.

General lesson: a drop or helper imported available_externally from another unit gives its callers no inferred
`captures(none)`. Stack-slot merging (one alloca instead of a copy) then fails and an extra memcpy appears. Near misses that differ
only by a stack copy before a call may have this cause.

## Reproduce

Linux x86-64, Python 3.12 with assertions, rustc 1.95.0 with llvm-dis/opt/llc in its sysroot, binutils objdump/nm.
From the repository root, with fresh directories:

```sh
v=research/work-items/RE-005-i3912-json-vote-register
p=research/work-items/RE-005-i3912-json-outcome-root-captures
bash $v/deps.sh work/base
bash $v/build.sh work/candidate work/base candidate
bash $p/diag.sh work/candidate work/diag
bash $p/mono.sh work/base work/mono
(cd $p && sha256sum -c MANIFEST.sha256)
```

offline.log is the raw output of these commands, with the scratch prefix shown as `work/`.
