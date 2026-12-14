# RE-010 · USD class settlement and order account movements

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This follows arms 51 and 59 past the [previous transfer handoff](../RE-010-node115-dispatch-integration/)
and tests the two-leg order path in `src/action-dispatch/src/account_preparation`.

## Transfer observations

At 0x2c037d4 the toPerp byte is inverted once. At 0x2c037e7 the wrapper
passes DEX zero, the selected address, the resulting direction and the
six-decimal amount to 0x2a82ea0. Only tag 0x1a2 takes the success branch
at 0x2c037f3. An ordinary failure copies the returned record and exits.
The Rust continuation returns the rejection to the caller. The preparation
route can still discard a leg rejection.

The DEX token is loaded at 0x2a82f14. Both representations of the
+0xa18 index reach 0x2a830a3 on a hit. A nonzero token or zero byte at
vault +0xb7 returns 0x15 before the multiplication by 100. A hit on
token zero with the byte set rejoins the ordinary transfer. This is
the same byte checked in the [borrow/lend guard](../RE-010-node115-borrow-lend-dispatch/).
A detached key-only view lacks this byte. For token zero the Rust model
reports InvalidReference(0xb7) when the row was not supplied. This is
an input error in the reconstruction.

[The verifier](verify.py) enters at 0x2c037a0 with the real ledger call,
using the [ledger packet's](../RE-010-node115-account-ledgers/) memory,
no-position margin summary, container hooks, prices and expected outputs.
It filters the 1,536 original rows to DEX zero and amounts below the
system bound. The 712 original rows produce 358 successes, 218 status
0x106, 132 status 0x34 and four checked absolute-value faults. Each
row is repeated with a singleton ring and tree, both permission values.
Per layout, 1,186 reject with unchanged state and 238 rejoin the original
result. The Rust test drives each arm with no vault and both vault flags
through admission and settlement. The user case without a vault selects
an explicit child. Tests check both balances, hold, entry notional, the
signed aggregate, secondary counter and touched keys.

On the zero reporting-mode path the verifier observes the 20-byte address
allocation, tag 0x800000000000000d, binary64 amount divided by one million
and original direction at 0x3fbb2a0. It checks the address and its release.
The allocator and release are hooks. No durable event is inferred. The
[replay](replay.log) includes six mutations of the guard, direction, tag,
success code and vault branches. No captured program was run.

## Placement and dispatch

[Static checks](orders.py) bind 71 instruction sites in six complete FDEs
and the direct call destinations. The [decoded sites](orders.log) include
the class-two enable check and reread at 0x2c3a24e and 0x2c3a34e, the
depth word at +0x58, token +0x58 of the DEX row and the two attempts at
0x2a8447d and 0x2a84500. A failed second leg reaches 0x2a846be. When a
source DEX exists, 0x2a83e70 credits it using the original quantity.
Tests reject each leg separately and preserve the market reply. See the
[placement evidence](../RE-010-node115-exchange-placement-accounts/) for
the callback boundary. A fresh run against the merged ledger matched
6,696 projections and detected all 36 mutations. The operation itself
is supplied by the caller.

[The closure audit](audit.log) uses the same 105 FDEs and 138,081 target
bytes as the earlier packet. The [LinkStakingUser](../RE-010-node115-link-staking-wrapper/),
[ReferenceOracle](../RE-010-node115-reference-wrapper/),
[CSigner](../RE-010-node115-signer-wrapper/),
[GovVote](../RE-010-node115-governance-vote-wrapper/),
[TwapCancel](../RE-010-node115-twap-cancel-wrapper/) and
[classifier](../RE-010-node115-classifier-body/) builds add 6,735 bytes.
In total 86 functions covering 105,429 bytes agree outside the recorded relocations. Zero match raw.
There are four registered unequal-size comparisons and 15 without a
registered full comparison. The [independent inner build](routers.log)
has the correct extent for both switch functions and two different local
jump bytes in each. The audit retains the original registered comparisons.
These local branch bytes have no relocations and stay unmasked. The
identity gate remains open. The borrow/lend position calculation and
application remain callbacks.

## Evidence

Change types: non-ui

Test results: The Rust implementation in `dda09d6e0fa1e5c99d7a5e3105430e7c39f55563`
was integrated with the concurrent exchange changes at
`b7f126268a26ae89a705103cc715070078f834e5`. Linux x86-64, Rust 1.95.0,
Python 3.14, Capstone 5.0.7. At `5e3e0caadf04d363673177a1f2de0f76bb791fe3`
the registry includes the five wrappers and the classifier.
[The offline log](validation.log) includes 234 dispatch tests in each
profile, 66 wire tests, 126 exchange tests and 46 node tests. The
loopback test timed out on the default temporary filesystem in both
parallel and serial runs. The node suite passed serially with a fresh temporary directory
on tmpfs, retaining the original 15-second timeout.

Proof of change: The initial integration ended at a forwarded balance
request. The same call now reaches the concrete ledger, including the
vault permission check, child key and the rejection path. Reproduce with
the following commands from the repository root.

```sh
p=research/work-items/RE-010-node115-dispatch-balances
python3 -B "$p/verify.py"
python3 -B "$p/orders.py"
python3 -B research/work-items/RE-010-node115-exchange-placement-accounts/verify.py
python3 -B research/work-items/RE-010-node115-dispatch-integration/audit.py
python3 -B research/work-items/RE-010-node115-inner-dispatch/verify.py
python3 -B research/work-items/RE-010-node115-classifier-body/verify.py
python3 -B research/work-items/RE-010-node115-borrow-lend-dispatch/verify.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [The regression runs](regressions.log) record per-file exit
codes from the repository's isolated test commands. An earlier full run
attempted 1,834 files with 93 failures. After integration, the 182-file
rerun included those 93. Seventeen clean-tree checks passed after commit,
and the directory-copy test passed from a tracked-file checkout without
the ignored analysis directories. Further batches covered 358 files,
five newly merged files and eight files from the exchange integration. These are separate runs. No complete pass
on the final checkout, hosted CI, captured execution or chain activity
is claimed.
