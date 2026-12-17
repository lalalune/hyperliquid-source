# RE-010 #3920 · Does an admitted resume need another stake unit?

DEX registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9dcb3ac3e73a839de51a4529a127e8f331174cd3.

## Evidence

Change types: non-ui

Proof of change: The [tree replay](../admission-tree/) supplied complete
stake replies. Now src/node115-hip3-disabled-record/comparison/admission_stake.rs
connects admitted_resume to the locked exchange crate's check_stake_requirement
with the deployer's snapshot and no extra requirement. The comparison harness
links the repository library directly. No production Cargo dependency changes.
The target interpreter now enters three more functions from the dispatcher
at 0x2c4aa37. No captured code executes.

Runtime logs: [offline.log](offline.log) records commands' tool versions,
input hashes, original bytes, visited instructions, FDE bounds and results.
ELF text offsets are VA minus 0x1000. At 0x2c59480..0x2c5995b selector 4
jumps at 0x2c594a1 over the new-deployment checks. Rust fixtures deliberately
set disallowed and maximal volume. The call at 0x2c596ff enters
0x235a050..0x235a26e. Calls at 0x235a070 and 0x235a168 enter
0x294ceb0..0x294cfbe. No indices 0 through 3 equal selector 4 at 0x294cf0b.
The products read the signed offset table at 0x602d1c and chain at +0xb9a.
Each lookup at GOT 0x64e7b50 (0x3c3bf50) follows four counts and release of
the 32-byte vector. Check owner +0xd88, exact deployer and zero EDX there.
Missing balance or unsigned below at 0x2c598df yields 0x11a. Equality
returns 0x1a2 and proceeds to resume. Only tag bytes defined by these paths
are compared alongside principal, early decision and both sets' membership.

Test results: Two joined builds matched all 2,048 cases. Four chains,
eight combinations of the three other categories, missing and required
minus one, equal and plus one balances, two PDIs, two permission layouts,
four admission states. 512 unauthorized, 512 disabled, 512 insufficient,
512 successful. Changing JB to JBE changed 256. Three record tests,
make doctor, make verify and make catalogue-check passed on the base.
The inherited unused-variable warning is from the wrong-principal control.

## Reproduce

From repository root, with fresh work names, Python assertions enabled.

~~~sh
q=research/work-items/RE-010-node115-exchange-halt/admission-stake
cargo +1.95.0 build --locked --offline --manifest-path src/exchange/Cargo.toml --target-dir work/ex3920
for i in 01 02; do
  python3 -Bu "$q/check.py" resume-stake$i >work/stake$i.log || exit 1
  cmp "$q/offline.log" work/stake$i.log || exit 1
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --locked --offline --manifest-path src/node115-hip3-disabled-record/Cargo.toml
~~~

## Limits

Count results at 0x2c58c70 and account balance are synthetic. Allocation,
memory primitives and drops remain hooks. No overflow or unwind coverage
here. Semantic comparison only, no new placement, mask or gate. Next
derive the first count from the same registry and vary sibling ownership.
