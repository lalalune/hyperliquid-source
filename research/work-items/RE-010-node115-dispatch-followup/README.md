# RE-010 · Node #115 dispatch callers, handlers and eight compiled bodies

The sole target is Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet covers `src/action-dispatch`, the linked comparison packets and
their registration in `research/byte-windows.json`. The Rust implementation
is at `b5497a97a`, the eight new comparisons at `815932cfe`. The joint audit
uses the same 105 exact FDEs and 138,081 bytes as the prior integration.

## Which state changes before control returns?

- [Agent approval](../RE-010-node115-agent-approval/README.md) checks the
  existing account indices and updates the agent index. The suite covers
  407 calls, 167 writer cases and 35 mutations.
- [ForceIncreaseEpoch](../RE-010-node115-force-epoch/README.md) checks the
  supplied records and publishes the new validator snapshot before the
  callback. A following vote sees that snapshot. The probe covers 108
  cases and 12 mutations.
- [Router callers](../RE-010-node115-router-callers/README.md) connect
  the stream and wrapped paths at 0x27048a0 and 0x2c69220 to callbacks
  for routing, preflight and reply conversion. The probe covers 446
  cases and 19 mutations. These callback boundaries and the separate
  end-block path do not establish native identity.
- [USD transfers](../RE-010-node115-usd-class-transfers/README.md) use
  the existing class transfer interface. Check a noncanonical flag after
  the disabled guard and require the root before settlement. Offline
  traces cover 586 dispatch cases, 168 ledger cases, 16 vault cases,
  six injected rejections and 17 mutations.

## What matches the compiled node?

| Probe | Function starts | Target bytes |
| --- | --- | ---: |
| [Key selector](../RE-010-node115-key-selector-body/README.md) | 0x2bdb5b0 | 865 |
| [Modify](../RE-010-node115-modify-wrapper/README.md) | 0x2c09ff0 | 1,568 |
| [CWithdraw](../RE-010-node115-cwithdraw-wrapper/README.md) | 0x2c16460 | 1,147 |
| [SendAsset, AgentSendAsset](../RE-010-node115-send-asset-wrappers/README.md) | 0x2c1a930, 0x2c0fdb0 | 2,982 |
| [SystemSendAsset](../RE-010-node115-system-send-asset-wrapper/README.md) | 0x2c0c520 | 1,535 |
| [USD, system spot](../RE-010-node115-usd-system-spot-wrappers/README.md) | 0x2c17dc0, 0x2c10d70 | 2,565 |

Each comparison reproduced its prior negative result and the second
build agreed with the first. Only checked relocation operands qualify for
normalization. The linked packets keep raw comparisons, toolchains, field
bindings and corruption controls. The selector table has a separate
368-byte check outside the FDE totals.

[Before](baseline.log) and [after](closure.log) the eight registrations,
the relocation-qualified count rises from 84 to 92, adding 10,662 bytes.
Two raw matches cover 653 dependency bytes. In total 94 of 105 extents
cover 116,091 bytes. Of the 92 central handler wrappers, 89 qualify.

The direct and timed switches, address resolution and frozen check have
unequal registered sizes. The [equal-length switch experiment](../RE-010-node115-inner-dispatch/README.md)
still differs at local branches. SpotSend, SystemBole, Hip3LiquidatorTransfer,
the second admission helper and three callers lack a qualifying comparison.
The [SystemBole comparison](../RE-010-node115-evm-handlers/README.md)
retains the stack and store differences. No identity gate changes. Callee
bodies, native state layout, linked data and whole-node equivalence remain
separate requirements.

## Evidence

Change types: non-ui

Test results: [Filtered offline output](tests.log) includes 250 dispatch
tests in each of debug and release, strict Clippy for the crate, 14 vault,
52 staking, 128 exchange, 46 node and 375 action-related Python tests.
The node tests used a temporary directory on tmpfs. The first catalogue
runs detected stale totals, unexpected first-party IDs and misplaced
pre-wave records after integrating upstream. Reordering the records before
Wave 20 and checking the exact additional IDs and totals allowed all 34
checks to pass at `15b99fcc1`. No evidence bytes were changed to resolve
the ordering failure. The full repository suite and hosted CI are outside
these results.

Proof of change: [Replay output](replay.log) records each of the ten
`verify.py` runs. For the wrapper builds the two dependency directories
come from the offline release builds described in their individual
packets. The selector and four behavior probes take no arguments.

Runtime logs: [Tests](tests.log), [replay](replay.log), [fixed audit](closure.log).
All comparisons used offline parsing, instruction interpretation or
independently compiled code. No captured executable or chain action ran.

```sh
p=research/work-items/RE-010-node115-dispatch-followup
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-010-node115-dispatch-integration/audit.py
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
python3 -B -m unittest discover -s tests -p 'test_action*.py'
python3 -B -m unittest tests.test_first_party_byte_census_115 tests.test_node115_catalogue tests.test_wave20_consolidation_115 -v
```
