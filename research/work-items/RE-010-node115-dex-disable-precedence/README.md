# RE-010 · Which error wins on a repeated HIP-3 disable?

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Rust base `38f2243a60fc2d8e58edecd8587ae0fb03370bc6` includes #11017.
On a validator-disabled row its registry setter reports `UnauthorizedDeployer`
for an owner requesting a user disable. On a migration row that call can
overwrite the migration state.

## Static observations

The [writer trace](../RE-007-node115-hip3-disabled-state-writer/README.md)
binds raw tag 14 to `disableDex`. Within the ELF VA range
`0x2c47660..0x2c4d2e9`, the successful lookup loads the row into RBX
and sets AL to 1 at `0x2c47a26..0x2c47a2d`. Table `0x60a800[14]`
selects `0x2c4830d`, which sets CL to 0x13 and jumps to `0x2c4834f`.
For a HIP-3 row the comparison at `0x2c4835f` tests byte `row+0x468`.
A nonzero byte selects error 0x178 at `0x2c4836e` before the owner
comparison at `0x2c4839a` or the [membership call](../RE-008-node115-hip3-permission-membership/README.md)
at `0x2c48594`. A permission failure on an enabled row yields 0xf4.

With a stable row and all required markets halted, the late table
`0x60a968` sees only zero and `0x2c4b080` writes 1. The late arm for
byte 1 cannot establish successful repeated disables on an unchanged row.

## Rust boundary and controls

The registry maps 0x178 to `DexDisabled(current)` and 0xf4 to
`UnauthorizedDeployer`. The extra current-state payload belongs to Rust.
The check applies to `authorize_hip3_action(DisableDex)` and the
non-override `set_disabled_state` request for `UserDisabled` introduced in
`8f0b55d0c`. Other requests and overrides keep their previous behavior.
Their policy is unresolved. The [exchange handler](../RE-010-node115-exchange-disable/README.md)
already checks the halted markets and performs its own write. This patch
changes only the registry projection. No captured execution, compiled-byte
comparison, normalization, or progress credit.

[Offline output](validation.txt) includes the instruction bytes and the
two static verifier commands. The writer checks 38 windows and rejects
1,040/1,040 corruptions. The membership verifier rejects a changed comparison.
The new test checks all three nonzero states against the owner, a disable
delegate and an oracle-only delegate. All nine pairs must reject at both
entry points and retain the original byte. Enabled controls distinguish
the two authorized callers from the oracle-only delegate.

## Reproduce from the patched repository root

Run the static commands in the log, then use separate Cargo targets for
the base, base with the regression test, and corrected implementation.
The middle run must fail on the validator-disabled row. Both complete
runs passed seven tests each, including two compile-fail doctests.

```sh
base=38f2243a60fc2d8e58edecd8587ae0fb03370bc6
mkdir -p work
tmp=$(mktemp -d work/dex-disable.XXXXXX)
mkdir "$tmp/patch-base"
git archive "$base" src/dex-registry src/node115-date-time-display \
    src/node115-hip3-disabled-record src/node115-hip3-disabled-state-codec \
    | tar xf - -C "$tmp/patch-base"
cp -r "$tmp/patch-base" "$tmp/patch-red"
cp src/dex-registry/tests/integration.rs "$tmp/patch-red/src/dex-registry/tests/"
cp -r "$tmp/patch-red" "$tmp/patch-fixed"
cp src/dex-registry/src/registry.rs "$tmp/patch-fixed/src/dex-registry/src/"
export CARGO_TERM_COLOR=never CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=1
for dir in patch-base patch-red patch-fixed; do
    (cd "$tmp/$dir" && CARGO_TARGET_DIR=../target-$dir cargo test \
        --offline --locked -q --manifest-path src/dex-registry/Cargo.toml)
done
(cd research/work-items/RE-010-node115-dex-disable-precedence && sha256sum -c MANIFEST.sha256)
```

The next question is which caller authorizes the separate 2/0 writer
at `0x50d3c80` and `0x50d3d0c`.
