RE-005 node #115: `<Hip3DeployAction as Clone>::clone`, local instance 0x5201f30 (partial, unequal extent)
=========================================================================================================

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the captured node was never executed. Lane rust-core-p08 (issue #11390); the function was on
that part list by address proximity. It is first-party action code, so the window is registered under `action-wire`.

Result
------

**1 new window, `0x5201f30..0x52037d0` (6,304 B, complete `.eh_frame` FDE), registered as an extent-mismatch
near miss** (`unmatched same-extent candidate` in the label). The rebuilt body is 6,296 B. With every number in the
operands masked, 1,328 of the 1,331 #115 instructions are equal, in order (`compare.json`, `offline.log`). The single
difference is one capacity test in an unwind cleanup:

| | instructions |
| --- | --- |
| #115 | `lea rax, [r15*2]; test rax, rax; je` (8 bytes longer) |
| build | `test r15, r15; jle` |

The cleanup drops the cloned `SetPerpAnnotation.display_name: Option<String>` when the `keywords` clone unwinds.
Both #115 instances (0x5201f30 and 0x5b58140) use the `lea` form. Not matched, not relocation-qualified.

How the function was identified (observations)
---------------------------------------------

- The local `Action::clone` 0x51f5970 (RE-005-node115-action-clone-local) calls 0x5201f30 in arm 0xca with a
  0xa0-byte payload. The other `Action::clone` (0x5b3ea20) calls 0x5b58140 in the same arm, the function that
  RE-005-i3912-action-clone names `Hip3DeployAction::clone` and leaves unmatched.
- 0x5201f30 switches on the first byte through a 25-entry table at 0x91dfb4 (23 distinct arms; entries 18 to 20
  share one arm: the three `bool` star proxy operations).

Harness
-------

`harness.patch` applies to the harness of RE-005-node115-action-clone-local (codegen-units 2). The changes:

1. The seven per-coin list variants (`SetMarginTableIds` ... `SetDeployerFees`) as `UnvalidatedMap<PerpCoin, _>`;
   #115 clones a BTreeMap in each arm. (Change suggested in the RE-005-i3912-action-clone README.)
2. `Hip3StarProxyOperation::CancelAll.assets` as an `Option` (same source).
3. No separate instantiation of the `Hip3StarProxyOperation` and `Hip3StarOperation` clones (same source).
4. `traits_direct` for `Hip3DeployAction`, so the address of the clone is not taken. This removes a `mov rax, rbx`
   before the epilogue, as RE-005-node115-action-clone-local found for `Action::clone`.
5. `SetSubDeployerInput { variant, user, allowed }` written as `{ key: (bool, Hip3SubDeployerActionVariant), user }`.
   **Stand-in, not the recovered source.** #115 clones each 22-byte element as a 2-byte copy and then the 20-byte
   user; the three-field struct copies all 22 bytes as one block. Deriving `Copy` on the variant enums, dropping
   `Copy` from `User`, a field order of allowed/variant/user, a local `[u8; 20]` user and a hand-written user
   clone did not change that (scratch runs, not committed). The tuple reproduces it. The layout is the one
   src/dex-registry records (allowed byte @0, action byte @1, user @2).

Field types tried for `display_name` without a change to the cap test: `Option<String>`,
`Option<UnvalidatedCollection<String>>`, `Option<Unvalidated<String>>`, and the variant as a tuple variant around a
struct (scratch runs, not committed). Inference: #115 has no range for that capacity register where the build has
one; its source is still open.

The cgu16 harness of RE-005-i3912-action-clone with changes 1 to 3 and 5 gives 6,226 B for the other instance
0x5b58140 (6,219 B). There #115 inlines `Vec<Cancel>::clone` in the star `Cancel` arm where the build calls it. That
instance is not registered.

Reproduce
---------

    python3 research/work-items/RE-005-node115-p08-hip3-deploy-clone/build.py --build --compare
    python3 research/work-items/RE-005-node115-p08-hip3-deploy-clone/build.py --register
    python3 tools/run_tests.py --only tests/test_hip3_deploy_clone_p08_115.py

`--build` needs rustc 1.95.0 and the vendored crates of this checkout (about one minute). In `offline.log` the first
compare used a masking that kept zeroed relocation displacements (`[rip]` against `[rip + N]`), which produced 80
hunks. The rerun masks those displacements and leaves 1 hunk.

New code is MIT. No gate changes.
