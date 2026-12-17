# RE-008 #3928 staking | Profile cooldown saturation

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Source base 726414b586338db04adc576ebbd7cf40c17298e2 plus this patch.

## Evidence

Change types: non-ui
Test results: offline.log records 63 passes including both clock paths
for four start/duration pairs at equality and one nanosecond before it.
Proof of change: before.log runs the updated supplied_cooldown test file
against base. Both new tests failed at equality. Reducing the cap by one
nanosecond admits an early change in control.log.
Runtime logs: offline.log contains original ELF VAs, selected disassembly,
FDEs, call relocations, target data and synthetic Rust runs. No capture ran.

From repository root using Python 3, logged toolchain and locked dependencies

    q=research/work-items/RE-008-node115-staking-crate-map/profile-clock-cap
    bash "$q/replay.sh"
    bash "$q/control.sh"
    (cd "$q" && sha256sum -c MANIFEST.sha256)

## Target observations

0x3c3eb71 and 0x3c3ebe4 call 0x3d66200 via 0x64e7e88 on state
+0x348 and +0x340 respectively. The first helper via 0x64e0f70 decodes
positive integral doubles in the fixtures by significand shift at
0x15edafd with zero masked fraction at 0x15edb08. The zero input exits
at 0x15eda57. At 0x3d66221..0x3d66249 seconds times a billion plus
nanos saturates at signed 64-bit maximum on either high limb or low
limb comparison. The quotient and remainder feed 0x162a9a0, including
carry at 0x162aa2d and day division at 0x162aa4d. The date helper
0x16290d0 checks reconstructed year at 0x1629259. A zero return selects
0x4679d0 via 0x3d662f8. replay.sh extracts both the immediate and the
fallback from ELF segments and derives expected CE day triples.

## Independent Rust interpretation and limits

validator_lifecycle.rs applies the cap before adding start nanos and
clamps only an overflowing date to packed year 262142, ordinal 365,
second 86399, nano 999999999. The first duration above the cap carries
854775807 ns, changing the day for the selected fixture. Rejections
preserve the complete state and distinguish 0x135 and 0x136.

Assume valid ordinary dates, consecutive CE days, normalized nanos and
exactly representable nonnegative whole seconds. No claim about reachable
configuration maxima, fractional durations, leap seconds, invalid inputs,
compiled bytes or full helper closure. No masks or gate request.
Next trace the missing time row branch from 0x3c3eb40 to status 0x155.
