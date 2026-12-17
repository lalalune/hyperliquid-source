# RE-008 #3928 staking | Partial validator profile updates

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 901d3b813a6106bcebd2b87263230a8617503234 plus accompanying diff.

## Evidence

Change types: non-ui
Proof of change: before.log shows the full replacement API and unconditional
clock check. A caller can now rename a validator during cooldown by omitting
both signer and IP. Full replacements route through the same patch operation.
Runtime logs: offline.log contains ELF VAs, instruction bytes, FDEs, RELATIVE
slots and focused tests on synthetic profiles. No captured execution.
Test results: suite.log records 56 passing staking tests. The OR to AND
mutation incorrectly accepts the IP-only case in control.log.

## Reproduce from root

    p=research/work-items/RE-008-node115-staking-crate-map/optional-profile
    git show 901d3b813:src/node115-staking/src/validator_lifecycle.rs | sed -n '/Inner lifecycle change/,+7p;/A full replacement/,+2p'
    bash "$p/replay.sh"
    bash "$p/control.sh"
    cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml

## Observations and interpretation

0x2c77a3c calls the change handler via 0x64e7f10. Within the
0x3c3d480..0x3c3f412 FDE, the action loads and stored profile fallbacks
support these field assignments (hex offsets, valid discriminants only).

| Field | Action | Omitted case |
| --- | --- | --- |
| Commission | +8 flag, +10 value | 0x3c3d594 skips overflow rejection, 0x3c3e7d3 selects stored +30 |
| Name | +18 | 0x3c3e07a sentinel 1<<63 takes old +8/+10 pointer and length |
| Description | +30 | 0x3c3e0e8 or 0x3c3e2f3 same sentinel selects +20/+28 |
| IPv4 | +48 | 0x3c3e79f uses +38 |
| Disable delegations | +63 | 0x3c3e7b5 value 2 selects +50 |
| Signer | +4e | 0x3c3e7ec retains stored +3c copied at 0x3c3e062 |

The merged record reaches validation at 0x3c3e884. At 0x3c3e970 two clear
presence bits fall through to profile insertion at 0x3c3e9bc. Either bit
branches to 0x3c3eb24 (see sibling supplied-cooldown for writes and tags).
The 64/64 mask cases check 16 bypasses and 48 early failures followed by
boundary success. An oversized stored name distinguishes inherited validation
from supplied-length preflight. Field names are inferred from the profile
layout. This independent Rust model excludes allocation, invalid wire tags,
missing clock rows and the +4d flag governing 0x3c35a10. No compiled
comparison, normalization, helper closure or gate. Next trace that flag
and the effects of the conditional IP call.
