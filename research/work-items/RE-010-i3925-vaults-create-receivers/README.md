# RE-010 #3925 · The state of the three createVault handlers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The node is read as bytes. The [lifecycle interpreter](../RE-010-i3925-vaults-lifecycle-whole-calls/)
runs the instructions on synthetic state. The question is which object
reaches each weak handler, what crosses the address boundary and whether
the recording variant changes the accepted action or its effects.

## Observation

Follow switch entry 7 relative to each [router table](../RE-001-i3925-vaults-router-receivers/).
At arm+35 the direct call selects the wrapper. At wrapper+218 the wrapper
calls the handler. Each handler spans an entire 1,794-byte FDE.

| Table | Arm | Wrapper | Handler | Exchange DEX count | Ledger events |
| --- | --- | --- | --- | --- | ---: |
| 0x60a360 | 0x2bdc248 | 0x283b2e0 | 0x2bdd3b0 | +0x7d0 | 0 |
| 0x927b08 | 0x55fa144 | 0x532e770 | 0x54a4cb0 | +0x7d0 | 0 |
| 0x927c78 | 0x55fb214 | 0x532e920 | 0x54a45a0 | +0x1340 | 55 |

All 198 handler entries have the Exchange base in RSI, creator in RDX
and request in RCX. Only one of the 66 requests per route fails before
the address helper. On all 195 entries to 0x46dba10, RSI and RDX carry
the creator and request pointers just observed. The [boundary probes](controls.py)
check the pair at 0x38d2ef0. Only the copy has its fee option cleared.
A one-unit increase in the fee leaves the successful address unchanged.
Changing the nonce changes the address. A missing fee still reaches this
step. A 100-byte name reaches it and 101 bytes return 0x158 before it.
Inverting the unsigned branch at handler+0x7c rejects a valid request
with the same error on all three routes.

The third layout inserts 0xb70 bytes at +0x7c0. Preserve this recorder
between creates while keeping the pointed-to balances and maps live.
The vector at +0x1008 grows by one 248-byte row for each success and
stays unchanged in length on refusal. The [55 rows](create.tsv) give
initial micro-USDC, the two concatenated addresses, the 44-byte active
LedgerDelta prefix and the 12-byte block time. The Rust test in
`src/vaults/tests/ledger_events_115.rs` uses the original requests and
replies from the lifecycle corpus. It derives each successful address,
rebuilds the sink call and compares the user order and delta bytes.
The block time is compared with the Exchange clock in the interpreter.

## Owner evidence and limits

All three handlers receive the whole Exchange before a Vault exists.
The address helper receives a user and creation request. This distinguishes
the incoming arguments from the selected Vault used later by distribution.
This is evidence for the joint review under [R4 and the single decisions](../RE-001-node115-ownership-rules/rules.md).
The ABI alone does not establish the original method declaration. No owner
or gate changes. Other actions use the lifecycle packet's original route.
Its heap and external call models apply. The imported CLOCK_REALTIME
returns a fixed 60 seconds plus 5 nanoseconds. This comparison excludes
unused delta bytes, event context hashes and persistent recording by hl-node.

## Replay

Run offline at repository root. [offline.log](offline.log) contains the
three lifecycle digests, branch controls and filtered Rust results.

```sh
p=research/work-items/RE-010-i3925-vaults-create-receivers
python3 -B "$p/create_routes.py"
python3 -B "$p/controls.py"
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/vaults/Cargo.toml
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test vault_lifecycle_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
