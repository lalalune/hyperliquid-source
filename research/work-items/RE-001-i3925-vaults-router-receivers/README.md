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

## RE-010 #3925 · Whole distribution calls and the recorded event

The follow-up at caafbe0c21e runs all three router arms through return
on the [lifecycle scenarios](../RE-010-i3925-vaults-lifecycle-whole-calls/).
Each arm reproduces the same 14,163 lines read by the Rust action-dispatch
test, including cash, follower balances, basis, totals, flags and rejections.
Of 140 distribution attempts, one per arm returns 0x154 before the call
(amount >= 0xccccccccccccccc), 35 fail in the callee and 104 succeed.
Inverting the JNE just after Vault::distribute on the first payout changes
state even though the replies are identical. See [whole.log](whole.log).

The large Exchange layout shifts the suffix at +0x7c0 by 0xb70. The check
keeps the same live maps, balances and depositors. It carries the extra
region between distributions, starting with an empty recording vector.
Only that layout reads the recording clock. Its inline state changes are
confined to the vector at +0x1008. It appends 527 rows of 0xf8 bytes
through 0x54a5ddc, slot 0x64ebc18 and the
[recording sink](../RE-010-node115-vault-ledger-events/) at 0x51fb310.
For each append the probe checks the one-element users vector, vault,
delta head, block time and allocation extent.

[distribution.tsv](distribution.tsv) records four tab-separated fields
in append order. The first three are inputs observed at 0x54a5d6e and
the last is output read from the appended row after return.

| Field | Source |
| --- | --- |
| Signed amount in micro-USDC after price conversion | R12 |
| Address of the delta entry | 20 bytes at RSP+0x30 |
| Vault key | 20 bytes at R15 |
| First 36 bytes of LedgerDelta | row+0x18 through row+0x3b |

The body takes the absolute value, converts to f64 and divides by one
million. LedgerDelta index 6 is vaultDistribution, confirmed separately
by serializer 0x53d2ff0. The vault's debit also has a single user, the
vault itself. The corpus includes 104 negative, 52 zero and 371 positive
converted amounts. Rust reconstructs these fields from the signed input
and addresses, checks the round trip, preserves the unwritten tail and
distinguishes an otherwise identical deposit tag.

This is synthetic offline interpretation with the lifecycle packet's
memory, allocator, libc and logging models. Import 0x64e1248 is checked
as clock_gettime and returns a fixed 60 seconds plus 5 nanoseconds for
CLOCK_REALTIME. Setup and non-distribution actions use the original arm
set. The Rust event helper starts after conversion, accepts a single
delta and does not implement a persistent recorder in hl-node. No event
context hash, unwinding, byte match or new gate is claimed.

```sh
p=research/work-items/RE-001-i3925-vaults-router-receivers
python3 -B "$p/whole.py" >work/vault-whole.log
cmp "$p/whole.log" work/vault-whole.log
cargo +1.95.0 test --locked --offline --manifest-path src/vaults/Cargo.toml --test ledger_events_115
cargo +1.95.0 test --locked --offline --manifest-path src/action-dispatch/Cargo.toml --test vault_lifecycle_115
```
