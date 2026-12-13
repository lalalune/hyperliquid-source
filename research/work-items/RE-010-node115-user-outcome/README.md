# RE-010 · UserOutcome admission and balance legs

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. Static analysis.
This study asks which amounts, token indices, balances and outcome IDs
reach the exchange operations for arm 79, and which writes survive failure.
The independently authored MIT code is in
`src/action-dispatch/src/{outcome,outcome/user,selection,transfers}.rs`
and `src/action-dispatch/tests/outcome_handlers.rs`.

## Caller and amount

The tag 0xd5 table entry leads to 0x2bda8ad. The router advances the
action by eight, then calls 0x2c19f20. At 0x2c1a255 the wrapper calls
0x283b5b0 with the original caller after common admission. The nested
path also calls this body at 0x2bdbbaf. See the earlier
[admission study](../RE-001-node115-outcome-admission/README.md).

The first two guards read +0x2a9 and +0x2a8 on exchange. A disabled
handler returns 0x92 before a pause can yield 0x193 reason 7. An original
address present in +0xa18 gives 0x15. The deciding condition is equality
with a key. The deque search sets AL on inequality at 0x24cd615. The
tree path through 0x1d65fc0 stores zero on equality. A mapping to self
therefore still rejects. The indexed alias table at +0x3ca0 is separate.

Offsets in the following table start at the outer tag. A nonnegative
signed qword at +8 selects operation 3. Otherwise bit 63 is cleared.
0x5f7478 holds the signed offsets used by 0x283b5b0.

| Index | Interpretation | Target | Amount header | IDs |
| --- | --- | --- | --- | --- |
| 0 | Split | 0x283b6fb | +0x10 | +0x28 outcome |
| 1 | Merge | 0x283b94a | +0x10 optional | +0x28 outcome |
| 2 | Merge question | 0x283b991 | +0x10 optional | +0x28 question |
| 3 | Negate | 0x283b9d5 | +8 | +0x20 question, +0x28 outcome |

The optional niche 1 << 63 bypasses both conversions. A present amount
is limited to 100 bytes before 0x43099f0 parses it. The scaler at
0x421e9d0 receives mode 0 and precision 5. The error codes in order are
0x158, 0xb0, 0xac, then 0x154 when the scaled integer fails the test
at 0x283b824. Multiplication by 0x5d4e8fb00bcbe61d modulo 2^64 followed
by rotate right 5 and comparison with 0xa7c5ac471b48 tests divisibility
by 100,000. Zero passes this first gate. The second conversion at
0x3c4a730 rejects zero and uses the selected token's +0x49 digits.
The handler maps its errors to 0x193 reason 1.

## Operation inputs and effects

0x469b0b0 and 0x469b4b0 receive exchange +0x90. Missing direct IDs yield
0xfc for outcomes and 0xfd for questions, with the offending ID. Each
outcome has two token indices at +0x18 and +0x38. 0x46dfab0 requires
exactly one pair at token +0x58/+0x60, then takes its second token.
0x3c049a0 requires both quotes to agree. The free balance used here is
total less hold with a floor of zero, through 0x4716cc0 and 0x45584b0.

* **Split.** After the quote check, 0x2c39080 tests the caller class at
  +0x3c. Classes 0 through 2 go directly to the split, class 4 requires
  +0x7b8 and the rest require +0x7b9 for that path. The alternate path
  reaches 0x239e390. At 0x2c39293 the direct path increments exchange
  +0x58 with saturation before 0x3c00da0. A question fallback rejects
  with reason 6. A quote amount indivisible by 1,000 gives reason 1
  before insufficient free quote gives reason 2. 0x3c025e0 produces
  the quote debit and two credits, each one thousandth of that debit.
* **Merge.** 0x3c00bd0 requires matching quotes before considering a
  zero balance. Without a specified amount it takes the smaller free
  side balance. A supplied amount uses quote precision. The test with
  0x1cac083126e978d5 and rotate right 3 requires a multiple of 1,000.
  After division by 1,000 both sides must cover it, else reason 3.
  0x3c02190 uses the same units for each side debit.
* **Merge question.** 0x3c01190 takes the fallback at +0x30 first,
  then the ordered set at +0x38. It uses the minimum free balance of
  the first tokens. The supplied amount uses the fallback's first token
  precision. The balance check precedes 0x3c027e0. A zero merge skips the
  quote lookup here. Otherwise a missing unique pair or unequal quotes
  propagate as internal status 0 or 15. For both merge operations a
  nonzero amount is multiplied by 1,000 before 0x3c00900. Overflow
  selects internal status 14. The model supplies the gross amount,
  fallback or standalone ID, quote index and mode to the continuation.
* **Negate.** 0x3c01a40 rejects a fallback with reason 5 and an outcome
  outside the member set with reason 4. It checks the selected second
  token's free balance before resolving the remaining records. 0x3c02d40
  credits the same amount to the first token of every other outcome,
  fallback first. Missing linked outcomes give reason 8.

0x2c269b0 accepts 0x25 without changes. Other statuses pause the market,
emit diagnostic 4, add a nonzero original user to the restriction tree
at +0xb78 and return 0x155. The corresponding settlement path uses
the deployer. Both use `State::finish_status` in this reconstruction.

## Limits and verification

The logical maps require a coherent snapshot. The token indices, pair
indices, caller classes and token digits must be supplied for the same
state. The model shares spot balances with reward claims. Host errors
for malformed input buffers and missing metadata are distinct from
action rejections. Exact decimal equivalence on arbitrary inputs and
native error payloads for oversized strings remain open. The alternate
account path at 0x239e390, adjustments at 0x3c00900, balance application
at 0x2c25160 and resulting status production remain continuations.
No captured artifact was run. There is no new byte match or gate change.

The verifier checks 40 complete FDE digests and 1,746 instruction sites
with Capstone 5.0.7 and Python 3.14.10. It rejects a mutation at each
site, the central cell, 17 linked slots and four operation cells.
It also checks the arithmetic identities behind both divisibility
tests. No byte masks are used. The evidence includes callees outside
the dispatch inventory.

Rust 1.95.0 passed the dispatch suite in debug (121 tests) and release
(128 tests), including the same 19 outcome tests in each. The latter
also discovered seven tests in the concurrently added order_batch
suite. Strict Clippy, eight l1-shared tests, 54 exchange tests and ten
serial integration tests of the rebuilt node passed. Only checkout
and home prefixes are redacted in the corresponding logs.

```sh
e=research/work-items/RE-010-node115-user-outcome
python3 -B "$e/verify.py"
for crate in action-dispatch l1-shared exchange; do
  cargo test --offline --locked --manifest-path "src/$crate/Cargo.toml"
done
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
