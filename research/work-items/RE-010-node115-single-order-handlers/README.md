# RE-010 · Single-order modification and TWAP cancellation

Component `action-dispatch`. Static analysis of Linux x86-64 node #115
at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The six [switch calls](../RE-010-node115-dispatch-switches/arms.tsv)
and [instruction selections](sites.tsv) use linked virtual addresses.

| Index | Action | Central | Direct | Timed |
|---|---|---|---|---|
| 12 | Modify | 0x2c09ff0 | 0x2939d00 | 0x52087b0 |
| 35 | TwapCancel | 0x2c0a610 | 0x2a2fb70 | 0x543aae0 |

## Observations

In the central wrappers both scalar selectors reach 0x2785b80, then
0x22be440 and 0x294c940. The call at 0x294c98d uses slot 0x64e5b38
(RELA 0x46aac00), also used after admission. Perpetual markets return
word 0 at +8 and an internal index at +16. Spot returns word 1 and a
pair index. The classifier checks the split points 10,000, 110,000 and
100,000,000. The two shared checks at 0x2c202b0 and 0x2c206b0 operate
on the effective user. Both action-specific calls use the original user.

* Modify reads the reduction byte at payload +0x4e (0x2c0a101).
  The asset dword is at +0x38. After both checks, 0x2c0a36a reads a
  separate mode at +0x50. The fourth and fifth arguments at 0x2c0a383
  point to the payload and payload +0x18. The direct and timed wrappers
  make local copies of exactly 24 and 56 bytes. This is the same split
  seen in the [batch loop](../RE-010-node115-batch-handlers/README.md).
  Success word 0x1a2 becomes tag 14. Errors leave with tag 15. At
  0x2c26cc3 the asset is read at order +0x20. The second market call at
  0x2c26cda precedes the spot test at 0x2c26cec. For spot, nonzero
  exchange +0x42ac produces 0x108 before the book call. The timed
  counterpart at 0x555d440 has this same guard.
* TwapCancel is reducing regardless of the caller's prior-key status.
  It passes its dword asset to 0x46aac00 again at 0x2c0a825. Next,
  IDs at least 0x0ccc_cccc_cccc_cccc produce 0x154 with the original
  ID and outer tag 15. On success the market discriminant, market
  index and ID occupy RCX, R8 and R9 at 0x2c0a868. At 0x2c2f03a
  only market 1 tests exchange +0x42ac. A set byte returns 0x108
  before either removal at 0x2c2f139 or 0x2c2f210. The wrapper copies
  this inner result unconditionally and writes **outer tag 5** at
  0x2c0a8c8. The timed path has the same distinction. This extends
  the [removal-path evidence](../RE-010-twap-cancel-path-115/README.md).

## Implementation and comparison limits

`src/action-dispatch/src/selection.rs` reuses `Change` and the checked
market resolver. It preserves the raw mode byte. `HandlerArgs::Modify`
owns one change and carries the mode and resolved market.
`HandlerArgs::TwapCancel` carries the market and ID. Both forward only
after their spot guard. `HandlerResult::TwapCancelRejected(0x108)`
keeps the nested failure distinct from an admission or ID error.
Book mutations, cancellations past the guard, result payloads after
the continuation, unwinding and rollback are outside this comparison.

The independent comparison harness reuses the locked admission harness.
It uses an external resolver and opaque helper calls. The Modify caller
projections distinguish borrowed central inputs from copied direct inputs.
The Boolean mode models code generation for a single byte. The caller
does not establish that all possible mode values are Boolean. The six
opaque success words model the three 16-byte stores at 0x2c27d32 through
0x2c27d42. Their meaning remains open.

The direct and timed functions match across 1,240 bytes with 1,220
equal raw bytes. All 1,216 bytes outside six verified four-byte relocation
fields agree. The two pairs of native callers also agree after accounting
for their call destinations. Only PC32, PLT32 or GOTPCREL fields with
addend −4 are accepted. There is no masking of branches or padding.

| Central comparison | Rebuilt bytes | Target bytes | Leading instructions checked | Different branch destinations |
|---|---:|---:|---:|---:|
| Modify | 1,566 | 1,568 | 186 | 6 |
| TwapCancel | 1,338 | 1,335 | 146 | 3 |

The verifier records those branches and checks all source and linked
operands separately. Modify computes the order pointer earlier in the
rebuild. Ten instructions preparing the call agree under that one
reordering. In both central wrappers the compiler lays out error exits
and cleanup differently. Neither receives byte credit. The harness
does not establish helper, relocated-data or whole-ELF identity.

## Evidence

Change types: non-ui

Test results: Two offline harness builds, five Python tests, 87 dispatch
release tests, Clippy and 48 exchange tests passed on Linux x86-64,
working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
The dependency builds emitted existing warnings. Repository-wide suites
have separate failures outside this packet. No captured node was run.

Proof of change: [Operand records and target hashes](records.json),
[raw objects by offset](rebuilt.hex) and [315 instruction sites](sites.tsv).
The corruption tests change all 35 linked operands, timed symbols,
argument offsets, bounds and result tags. The six Rust tests in
`src/action-dispatch/tests/single_order_handlers.rs` cover both prior
bypasses, two markets, reduction versus mode, error precedence, the
ID boundary, post-check user writes and short inputs.

Runtime logs: [Offline comparison and test output](validation.txt)
includes the prior failing controls. Two initial expectations for an
unrestricted DEX incorrectly assumed the class for an explicit approval
row. The corrected expectations follow the unrestricted branch.

```sh
p=research/work-items/RE-010-node115-single-order-handlers
python3 "$p/verify.py" --rebuild
python3 -m unittest -v tests.test_action_dispatch_single_order_handlers_115
cargo +1.95.0 test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/action-dispatch/Cargo.toml -- -D warnings
cargo +1.95.0 test --offline --locked -j 2 --manifest-path src/exchange/Cargo.toml --tests
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
