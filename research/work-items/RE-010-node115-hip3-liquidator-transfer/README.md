# RE-010 · HIP-3 liquidator transfer

Component `action-dispatch`, arm 82, tag 0xd8, Linux x86-64 node #115.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All target addresses below are linked virtual addresses. The change in
`src/action-dispatch/src/selection.rs` covers the central path through
the handoff at 0x2c6772b.

## Observations

The central switch calls 0x2c0cb20 at 0x2bdab62. Prior-key rejection
0x120 precedes a 100-byte DEX name limit at 0x2c0cdd6 and error 0x158.
The resolver at 0x446af70 returns the first row for an empty name. A
nonempty search uses stride 0x510, skips rows marked at +0x378 and
compares length and bytes using the name behind +0x4a0. Failure is
0x156. Both callers load the index at +0x50. The central path inserts
key tag 2, then calls 0x2c202b0 and 0x2c206b0 with the effective key.
The latter uses flag zero. The copy at 0x2c0cedb uses the original
20-byte user before calling the same entry as the direct switch.

The direct entry 0x285e370 copies the name into owned storage with
length equal to capacity and pointer 1 for an empty name. It copies
the qword at payload +0x18 and the direction byte at payload +0x20.
The action tag takes eight bytes before this payload. The call at
0x285e3ff enters 0x2c675a0. A returned word of 0x1a2 selects success
tag 14, otherwise the wrapper propagates the error under tag 15.

| Site | Condition or operation | Result |
|---|---|---|
| 0x2c675c4 | Name length at least 101 | 0x158 |
| 0x2c675ef | Amount at least 0x0ccc_cccc_cccc_cccc | 0x154 with amount at +8 |
| 0x2c675fe and 0x2c67659 | Zero amount | 0x30 for deposit, 0x31 for withdrawal |
| 0x2c67603 | Inexact multiple of 1,000,000,000 | 0x19b |
| 0x2c67682 | Repeat DEX resolution | Propagate failure |
| 0x2c676ac | Resolved index zero | 0x156 |
| 0x2c676b5 through 0x2c6772b | Mode 2 and copied user | Pass name and references to index, user, amount and direction |

The mapping of direction and step errors uses the
[error display arms](../action-wire-error-display-115/arms.tsv).
The verifier reads each string in the ELF. For the step predicate,
the inverse of 0x8e47ce423a2e9c6d modulo 2⁶⁴ is 1,953,125. The
target rotates the product right by nine and accepts a result
`q < 0x44b82fa0a`. In that range the inverse rotate is a shift left
by nine without wrap. The input is therefore `q × 1,000,000,000`.
The largest allowed q makes that product fit in a u64 and the next
q overflows. Conversely every representable multiple inverts to one
of those q values. This accounts for every u64 before the additional
zero and overflow tests.

## Scope and comparison

The state adapter uses the position of each DEX as its index and
represents skipped rows by absent names. Missing root storage, short
buffers and inconsistent string headers are adapter errors. Inputs
are decoded actions with a valid direction byte. No special handling
of the literal name `spot` occurs at this resolver.

The timed switch calls 0x5349b70. It delegates to 0x55e7a80 and then
0x558e680. The verifier checks both native pairs outside the four-byte
call displacements, resolving each destination separately. The central
handoff at 0x2c3adf0 has class and flag branches. The continuation
0x2c41710 reads the captured fields and increments a saturating counter.
Neither that continuation, account effects, balances nor rollback are
implemented here.

The isolated Rust comparison uses the locked admission harness and
opaque helper boundaries. All five FDEs have unequal extents. The
central rebuild is 1,542 versus 1,636 bytes. Each inner wrapper is
282 versus 267, with an extra allocation error path. Each processor
is 557 versus 550 with different cleanup placement. No byte credit
or whole-module identity claim follows from this comparison.

## Evidence

Change types: non-ui

Test results: On Linux x86-64 at base
`043140db1f03cf49f10d462436a5f385ad28abb3`, five Python tests, 97
release dispatch tests, Clippy and 51 exchange tests passed offline.
Two dependency directories reproduced the comparison. Existing
dependency warnings and the initial exchange compile failure during
an unrelated outcome edit are recorded. The exchange rerun passed.
The wider repository suite has separate failures. No node was executed.

Proof of change: [297 instruction sites](sites.tsv), [comparison and
arithmetic proof](records.json) and [raw rebuilt bodies](rebuilt.hex).
The corruption controls cover 38 linked fields, seven predicate
instructions and the two timed destinations. Five production tests in
`src/action-dispatch/tests/hip3_liquidator_transfer.rs` cover the
former zero-deposit bypass, size limits, error order, the DEX root,
the original user, directions and owned arguments.

Runtime logs: [Offline comparison and test excerpts](validation.txt)
include the prior failing control and reruns.

```sh
p=research/work-items/RE-010-node115-hip3-liquidator-transfer
python3 "$p/verify.py" --rebuild
python3 -m unittest -v tests.test_action_dispatch_hip3_liquidator_transfer_115
cargo +1.95.0 test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/action-dispatch/Cargo.toml -- -D warnings
cargo +1.95.0 test --offline --locked -j 2 --manifest-path src/exchange/Cargo.toml --tests
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
