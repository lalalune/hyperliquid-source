# RE-001 #3925 · Six open action handlers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 87583466f6c. Static parsing and interpretation of synthetic state only.

## Router selection

The [dispatch inventory](../RE-010-node115-action-dispatch-binary-inventory/)
uses D2 for action-specific handlers. At each inner router, resolve the signed
table displacement, decode entries 6 and 42 relative to the table base, then
decode each straight-line arm up to its first call, at arm+35.

| Table | Action 6 | Action 42 | Call at +58 in action 42 | Vault map |
| --- | --- | --- | --- | --- |
| 0x60a360 | 0x285c7e0 | 0x283cf80 | 0x2bddac0 | +0xa18 |
| 0x927b08 | 0x5342e30 | 0x5330160 | 0x54a6000 | +0xa18 |
| 0x927c78 | 0x5343700 | 0x53300a0 | 0x54a53c0 | +0x1588 |

All three create-subaccount entries (7,358 bytes) are the immediate action
handlers. They stay with action-dispatch under D2. Two have no window.
The three immediate distribution handlers are also dispatch. Each is 180 bytes.
Their downstream functions have no windows and no D2 claim.

## Downstream receiver

For the three distribution callees, interpret a three-record map with
the requested vault between two closed neighbors. A wrapped ring starts at
slot four of five, with 0xd0-byte rows and value at +24. A leaf tree starts
values at +8 with stride 0xb8 and keys at +0x7f0. For each function and
layout, verify these six cases.

| Input | Result |
| --- | --- |
| Missing address, last byte changed | 7 |
| Closed byte +0xb4 set | 8 |
| Leader +0xa0 differs in the last byte | 17 |
| Quantity exceeded by one | 18 |
| Close, amount zero | RSI is the selected value, RDX and RCX are zero |
| Explicit amount equal to available quantity | Same RSI, RDX is 1, RCX is 10,000,000 |

At the handoff, slot 0x64e7888 resolves to Vault::distribute at 0x44a97b0.
R8 points to a separate context containing the first house, state+0x80
and state+0x670. Under [R4](../RE-001-node115-ownership-rules/rules.md),
the operation is on the selected Vault, as in the
[tag 52 receiver decision](../RE-007-i3920-ownership-decisions/README.md).
This supports counting the three bodies as vault leads. The 8,649 bytes
remain unmatched. An original Rust method declaration cannot be read
from this ABI, so the owner is inferred. No registration or gate changes.

## Evidence and limits

[Offline log](offline.log) records 36 prefixes and six controls that change the
closed check to read +0xb5. The interpreter follows the actual ring search
and tree walk. It models memcmp, skips destruction of the unused 0x156 error
and supplies the quantity result. It stops at the distribution handoff.
Post-call logging, ledger writes and unwind are outside this probe.

Run with Python 3.14 and Capstone 5.0.7 from the repository root.

```sh
p=research/work-items/RE-001-i3925-vaults-router-receivers
python3 -B "$p/verify.py" >work/vault-routers.log
cmp "$p/offline.log" work/vault-routers.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
