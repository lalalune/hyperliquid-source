# RE-009 · Issue #3923 · Seven compact checkpoint values

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `c49ccc8bafed552e47660114aabdbbb4c8bb14f2` plus this change.
Which bytes follow seven of the [named keys](../named-checkpoint/)?

## Observations

The [replay](verify.py) checks 21 dispatches. The [records](records.json)
give the key, state offset, load VA and width in instruction bytes, call VA,
destination and any enum literals. The function table gives actual FDE sizes
and SHA-256 digests. Addresses are ELF VAs. The selected paths are named
mode with valid values and successful writes.

| Field | Compact offset | Expanded offset | Value |
| --- | --- | --- | --- |
| chn | 0xb9a | 0x170a | Local, Sandbox, Testnet, Mainnet |
| pdl | 0xb98 | 0x1708 | boolean |
| hcm | 0xb99 | 0x1709 | disabled, reduceOnly, enabled |
| spot_disabled | 0x42ac | 0x4e1c | boolean |
| evm_enabled | 0x42ad | 0x4e1d | boolean |
| hip3_no_cross | 0x42ae | 0x4e1e | boolean |
| dex_abstraction_enabled | 0x42af | 0x4e1f | boolean |

Writers 0x5480950 and 0x5481900 use byte loads. The other wrapper at
0x26a2810 reaches 0x22ebdc0, then 0x2c6bee0 and its Locus child 0x2a8b860.
These use the compact offsets for all seven inputs. The loads for pdl and
spot_disabled there span four bytes each. Helpers 0x2b70c30 and 0x2ce8da0
retain the argument in EBP and OR only BPL with 0xc2. For valid inputs
the marker helper returns 0xc2 or 0xc3 unchanged and the caller stores AL.
This agrees with 0x56783a0 in the other two writers.

Both chn jump tables index signed displacements relative to their own base.
The hcm helpers branch on zero and then compare against one. Each branch
passes an exact pointer and length to the string writer. The table lists
the spellings in tag order from zero. All fit MessagePack fixstr.

## Interpretation and limits

The [Rust encoder](../../../../src/node115-abci/src/state/named_checkpoint.rs)
uses the compact materialized image and the existing ChainName codec.
For hcm only tags 0 through 2 are modeled. Rejecting invalid enum and
boolean bytes is local validation. The native hcm fallback alone does
not establish which other byte values can reach it. The caller supplies
67 child values. The third path's remaining fields, full checkpoint bytes,
root agreement and native error handling are open. No compiled identity,
new window, mask or milestone change.

## Evidence

- Change types: non-ui
- Proof of change: Seven values formerly supplied by the caller now come from the image. [Rust tests](../../../../src/node115-abci/tests/named_checkpoint.rs) exercise 384 valid combinations, invalid tags at every offset, and child failure before invalid tags.
- Test results: [Offline log](offline.log) covers local Rust tests and [Python controls](../../../../tests/test_abci_compact_checkpoint_values_115.py) for swapped table entries, wrong markers and register substitution.
- Runtime logs: Only local tests ran. The captured executable was read as data. No hosted CI or whole repository test pass claimed.

Run from repository root with Python 3.12 and Capstone 5.0.7. Integrated
library tests use the crate manifest. No new compiler probe is claimed.

```sh
u=research/work-items/RE-009-node115-abci-closure/compact-values
python3 -B "$u/verify.py"
python3 -B -m unittest -v tests/test_abci_compact_checkpoint_values_115.py tests/test_abci_named_checkpoint_115.py tests/test_abci_closure_115.py
cargo +1.95.0 test --offline --locked --target-dir work/abci-test --manifest-path src/node115-abci/Cargo.toml
(cd "$u" && sha256sum -c MANIFEST.sha256)
```
