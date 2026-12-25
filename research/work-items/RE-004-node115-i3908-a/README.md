# RE-004 #3908 · Spot send fee fallback to perpetual collateral

Does a failed spot hold cause the transfer principal to count against a
perpetual DEX, and which row supplies the fee?

Linux x86-64 #115 only, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base main `bf0aa906413e5f939677e90712503e713629347f`.

The supplied lalalune #3908 acceptance item remains valid on this base.
Its counts are stale (docs/PROGRESS.md now lists 854 assets windows).
Identity remains false. The [paid fee packet](../RE-004-i3908-spot-send-fee-paid/README.md)
identified the ceiling and filter statically and excluded kind 2 from its runs.
In src/hl-node/src/spot_send.rs pay_fee still returns an unsupported error
for a funding account after a failed hold. This packet adds an independent
Rust selection step with the existing exchange token_scaling module, and
compares query order, arguments and returned fields for that missing branch.

## Observations

The FDE table places both calls at 0x2bfdea2 and 0x2bfff48 in
[0x2bfd360,0x2c0045a). Both target [0x2bfc4e0,0x2bfcecd).
Inspect from the repository root with GNU objdump 2.42.

```sh
objdump -Mintel -d --start-address=0x2bfd360 --stop-address=0x2c0045a artifacts/node/115/hl-node | grep 2bfc4e0
objdump -Mintel -d --start-address=0x2bfca8c --stop-address=0x2bfcc00 artifacts/node/115/hl-node
```

check.py interprets #115 instructions with tools/x86_115.py from 0x2bfca8c
(price already in RAX), including the call at 0x2bfcaa1 to
[0x4217e60,0x4217f8b). The token row stride is 0x158. At +0x48/+0x49
the two decimal counts determine the multiplier. The division helper
(slot 0x64dfaf8 → 0x63efec0) is modeled with unsigned Python division.
The discarded temporary cleanup 0x2c94f00 is stubbed. The spot predicate
(0x64e64a0 → 0x3bf4fa0) and row capacity (0x64e5078 → 0x446bdd0)
are fixture responses. Both hooks check the copied 20-byte synthetic account.

* Scaling failure and carry at 0x2bfcad8 both produce 0x154 before either
  query. The same-token addition at 0x2bfcad0 changes the hold argument
  but leaves the fee in RBX. Spot success writes kind 1.
* On failure, the scan uses +0x7c8/+0x7d0 and stride 0x510. Only rows
  with +0x378 exactly 2^63 and +0x58 equal to the fee token are queried.
  The unsigned comparison at 0x2bfcbf3 accepts equality. The first passing
  row supplies +0x50 to output +0x10. Kind 2 stores the rounded debit at
  +0x18 and original units at +0x20. Both successes write 0x1a2.
* Stops are 0x2bfcc00 (resume candidate loop), 0x2bfcccf or 0x2bfcd79
  (success), and 0x2bfcd01 (error). Only defined selection fields are
  compared. Bytes +9/+40 are checked separately for fixed inputs 1/0.

## Inference and limits

For 101 fee units and 900 same-token principal, spot needs 1001. The DEX
needs only ceil(101/100) = 2. In the mixed fixture indices 0 and 1 fail
the filters, 2 offers one, 3 offers two and 4 is never queried. This
supports ordered selection without pooling. Extreme numerators and zero
test the local arithmetic contract, with no claim of wire reachability.
The price, token choice, hold decision and available amounts are inputs.
No actual withdrawal, account mutation, full transfer replay, production
wiring, byte match, registerable window or gate change is claimed.

## Evidence

Change types: non-ui

Test results: On the base above plus this packet, rustc 1.95.0 (59807616e),
Python 3.12.3, Linux x86-64. Run from root.

```sh
sh research/work-items/RE-004-node115-i3908-a/replay.sh
```

Proof of change: 44 matching selections including maximum unsigned values,
scale and sum overflow, floor before ceiling, exact capacity and first-fit
ordering. Four in-memory instruction changes independently break equality,
form filtering, unsigned ordering and the remainder increment.

Runtime logs: [offline.log](offline.log) records each target observation and
the rejected controls. make doctor ran. make verify stopped at the existing
tools/elf_index.py digest mismatch after input verification. Full suite and
catalogue checks deferred to integration.
