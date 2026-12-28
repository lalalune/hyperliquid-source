# RE-010 #3912 · Exchange receivers in the global vote executors

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base a31ed3c9de2. Static disassembly and instruction interpretation
only. The reconstructed Rust tests use synthetic users and balances.

## Which side of the vote boundary holds the state?

The [exchange review](../RE-010-node115-exchange-binary-inventory/review.tsv)
calls 17 open action-wire candidates Exchange methods. Recheck them with
the [assets argument analysis](../RE-001-node115-assets-binary-inventory/state.py)
and two independently identifiable fields. [receivers.log](receivers.log)
records the extents, raw body digests, direct executor calls, field accesses
and layout substitutions. No mask is applied.

The writers at 0x5480950 and 0x5481900 pass the literal Books with the
address at +0x3ad8 or +0x4648, and initial_usdc_evm_system_balance with
the word at +0x4268 or +0x4dd8. The latter field name is explicit.
The reading of Books as [spot books](../RE-009-state-encoder-layout-115/)
is inferred. Both sit past the end of Locus in either layout.

| Field used in receiver | 0x28cd7a0 | 0x538cd30 | 0x5397b50 |
| --- | --- | --- | --- |
| Compare initial balance on transfer | 0x2bfd360 | 0x54e9610 | 0x54e6510 |
| Read both words at Books +8 and +16 | 0x2c52d30 | 0x55c3680 | 0x55c3ea0 |
| Read and write initial balance in BB(l) | 0x2c552f0 | 0x55c8120 | 0x55c86c0 |
| Read initial balance in BB(d) | 0x2c70160 | 0x55ffc90 | 0x5600b00 |

Each executor hands its rdx unchanged to rsi. Each callee itself uses
the corresponding fields through that receiver. The data-flow analysis
unions possibilities at control-flow joins. These are [R4](../RE-001-node115-ownership-rules/rules.md)
probable based on the receiver fields. The file spot_meta.rs alone
previously suggested assets. There is no symbol proof. The mismatching
[0x55c86c0 window](../RE-004-node115-usdc-evm-contract-55c86c0/)
already has a registry entry outside this inventory. Leave it unchanged.
The other 11 resolve 57,770 bytes of uncertainty in the action-wire list.

Three candidates read only up to +0xb9a or +0x170a in this test, still
within Locus. Three others have a request switch without these direct
accesses. This test leaves all six open. It does not settle indirect
callers or assert that no other callers exist.

## What does BB(l) change?

The [selector map](../RE-010-i3912-voteexec-dispatch/) identifies outer
word 95, inner word 2^63 + 1 and the 20 bytes at +16. The three calls
start at 0x28ce56c, 0x538daf5 and 0x5398915. The [replay](contract.py)
continues through the contract setter, user maps, hold guard and
[spot balance changes](../RE-004-node115-spot-balance-apply-delta/).
It extends the earlier setter disassembly with state comparisons.
[contract.tsv](contract.tsv) includes 114 votes per executor in 72
sequences, with the special token absent, zero and one. Every executor
agrees. Three branch inversions change the result.

* A nonzero address is compared with every present token contract,
  including token zero. A duplicate takes precedence over an existing
  initial balance. The two static messages have the same tag 0xee.
* The system account is twenty 0x22 bytes when token zero is special,
  otherwise 0x20 followed by 19 zeros. A successful set writes the
  address and extra byte 0xfe to token zero, debits the system total,
  credits that total to the zero address and credits 2^63−1 to the
  system. The initial balance becomes 2^63−1. The interpretation of
  0xfe as signed extra decimals −2 follows the token metadata layout.
* The zero address is an unset request. The guard at 0x3bf50b6 requires
  hold + initial to fit u64 and stay at or below total. Success debits
  initial and clears the initial word. The contract metadata survives.
  Sequence 33034 shows the same contract still rejected after unset
  and a different one accepted. The saturation reports at 0x6487478
  and 0x6487460 identify hold subtraction and total addition in order.
* BB(b), inner word 2^63 + 5, clears the 32 bytes at +0x37b8 or +0x4328.
  [reset.log](reset.log) covers 18 whole-buffer checks with both latch
  values. The Rust projection uses the four existing high_water words.

The harness uses the [same interpreter hooks](../RE-010-i3912-global-hl-only-perps-115/)
for memory operations, allocation and hash seeds, models the completed
lazy initialization flag at 0x64fd9a8, and records calls to 0x4524e40
without running the event logger. Both users and the system record
already exist. Contract replay compares the Exchange buffer outside
the permitted writes, both metadata rows, selected balance words and
holder keys. Rust projects token zero balances, record membership and
holder membership. It does not reproduce map storage, event delivery or
holder ordering. Supply this state before replay. Missing user creation,
an empty token list panic, tree balances and unwinding are outside the
comparison. No compiled-body, registry, full-node or identity credit.

## Reproduction

Run from the repository root. The assets scan caches its digest-bound
decode in work/. The Rust integration test decodes both container modes.

```sh
p=research/work-items/RE-010-i3912-exchange-receivers-115
python3 -B "$p/receivers.py" | diff - "$p/receivers.log"
python3 -B "$p/contract.py" | diff - "$p/contract.log"
python3 -B "$p/reset.py" | diff - "$p/reset.log"
cargo +1.95.0 test --manifest-path src/exchange/Cargo.toml --locked --offline --test global_usdc_contract_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
