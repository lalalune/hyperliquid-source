# RE-010 #3912 · ww token flags and quote prices

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Started at 4c2e2e4b0d6. No captured executable ran. Static ELF addresses,
exclusive ends. No new window or gate credit.

## Where does ww diverge from xx?

Both pass through the [same validator](../RE-010-i3912-token-flags-115/).
The ww path has another failure before merging the set. It also
updates token prices and every DEX collateral scale even on an empty
vote. [trace.py](trace.py) follows selector 70 from each dispatcher and
checks the operations in the setter and its final call.

| Dispatcher | Validator | Setter, 618 bytes | Refresh | Refresh size |
| --- | --- | --- | --- | ---: |
| 0x28cd7a0 | 0x28faf90 | 0x2bedcb0 | 0x2bec9d0 | 1,528 |
| 0x538cd30 | 0x53c3c00 | 0x54c8980 | 0x54c5f30 | 1,383 |
| 0x5397b50 | 0x53c3830 | 0x54c8710 | 0x54c64a0 | 1,383 |

The [two shorter refresh bodies](../RE-004-spot-quote-scales/) share
a compiled model. In the longer copy the special-token search starts
inside the function. When the special token at +0x88 is already in +0x3b8, the branch
at 0x2beca45 skips the call to 0x26db6f0 at 0x2beca90.
The active quote list call is at 0x2becb69 in this copy. The entry
writer at 0x2becc7f calls 0x2dc5890, compared with 0x4dd4180 at the
other two sites. Those callees are identified here by use.

- The setter tests the value byte against 1. Only enables scan the
  344-byte token row's pair index list at +88/+96. The first 32-byte
  pair with zero at +8 satisfies the check. Exhaustion writes 0xfa.
  No merge occurs on this path. Disables bypass that scan.
- Success calls 0x44da4f0 through 0x64e6af8 on +0x3b8. The xx set at
  +0x3d0 is independent. The refresh adds the optional token, selects
  [zero-status keys](../RE-001-node115-l1-quote-keys/) from +0x378 and
  visits the extra set. Token zero writes one. A missing price leaves
  the old value at +0x318 intact.
- The nonzero price selector [0x3bf61d0](../RE-007-risk-spot-price-route/)
  prefers a direct pair. Otherwise only the first pair can select
  an intermediate. The two reads through 0x64e4e90 visit the intermediate
  leg first. 0x3c201e0 combines them with that token's precision.
- Each refresh loads [0x3c49220](../RE-004-i3908-assets-rebuild-clamped-token/)
  through the GOT. The loop reads the collateral at row +0x58,
  scales 1,000,000,000, divides by 1e9 and writes an f64 at +0x4e0.
  The row stride is 0x510. The last layout shifts the DEX vector and
  book context by 0xb70.

## Implemented scope

[Exchange::apply_global](../../../src/exchange/src/global_actions.rs)
calls the [ww implementation](../../../src/exchange/src/global_actions/quote_flags.rs)
for ordinary books. It uses the explicit token-pair lists in stored
order, treating an absent list as empty. Callers seed these lists and
the existing ww set from the same state as the vote. This models valid,
unique map keys. No inference about malformed wire duplicates.

The exchange lacks the indexed-outcome question and opposite-book
records at this call boundary. If the requested price needs that state,
the implementation returns Unsupported before committing changes.
Invalid indices and decimal metadata that would fault in native code
are outside the projection and also give Unsupported. Staging those
updates is a local safeguard. The chain-3 deviation lookup has no
observed state effect and is omitted. The main DEX's +0x4e0 value uses
the existing clearinghouse price field. No separate account snapshot
is changed. This evidence does not close any executor body, helper
identity, unwind or whole-node gate.

## Replay

From the repository root with Python 3.14.10, Capstone 5.0.7 and
rustc 1.95.0. The [log](offline.log) records all six FDE hashes,
the 54 single-operand mutation checks, focused test results and the
existing disabler comparison for the shared global action file.

~~~sh
p=research/work-items/RE-010-i3912-ww-quote-refresh-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/trace.py"
cargo +1.95.0 test --locked --offline --manifest-path src/exchange/Cargo.toml \
  --test global_quote_flags_115 --test global_token_flags_115 --test global_outcome_constants_115 \
  --test global_vote_fields_115 --test global_auction_115 --test global_main_dex_115 \
  --test global_actions --test funding --test risk_step_whole_115 --test cap_markets_vote_115
cargo +1.95.0 check --locked --offline --manifest-path src/exchange/Cargo.toml --tests
python3 -B research/work-items/RE-012-i3927-node-disabler-votes/verify.py
~~~
