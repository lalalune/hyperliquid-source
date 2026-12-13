# RE-005 · VoteGlobalAction payloads at the signing boundary

Target Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`.
This packet resolves the last action index without compact-to-named
signing conversion. The scope is the canonical writer forms.

## Selectors

The action word is shared with the vote. 0x28ebe05 subtracts 20 and
0x28ebe0e uses entry 77 for the underflow case. The 114 signed relative
offsets start at 0x5fc954. The DD path uses the 18 offsets at 0x5fc454
in 0x28e3f50. [selectors.tsv](selectors.tsv) gives the observed block
for each supported word and the case-sensitive labels from the
[earlier named probes](../RE-005-node115-action-named-wire/votes.tsv).
The retained negative result for word 97 still applies. It reaches DD
but would index child 95, outside that table. No valid native layout
is inferred for this word. The 133 remaining words select 131 distinct
payload schemas. The DD.r cases at words 0, 1 and 3 differ in how the
first optional limit is stored. Only word 1 emits a non-nil b value.
The Rust selector reports the two table indices and retains b separately.

All forms keep the top-level map with type and vote key. A DD value
has a further one-key map. There is no reliable mode bit in that
prefix. For example F keeps an array around its selector and tagged
value in both modes. Only the record under E changes. The public
reader therefore tries each complete schema under one consistent
struct mode and verifies the result by re-encoding. The named reader
only tries map mode. The 131 Rust variants use the wire spellings.
The DD prefix distinguishes child names from the primary vocabulary.

## Native layout checks

[votes.py](votes.py) constructs independent native inputs. Offsets below
are decimal bytes following the shared Action word.

* DD.r reads t from 224. The four optional limits use the Action word,
  then flags at 8, 24 and 40 with values at 0, 16, 32 and 48.
  The optional l string starts at 56. The rate group at 80 contains
  min_rate, max_rate, kink_rate and kink_utilization. The two distinct
  Mp and mp strings start at 176 and 200. DD.t embeds the four observed
  borrow/lend variants, a nullable amount, a token and a user.
* DD.rl uses four flag and value records plus three words at 64, 72
  and 80 where zero produces nil. The same zero convention holds for
  N.s, N.j, the d and i fields inside F and PP parameters and the
  presence of the qqq record. Ordinary optional integer fields can
  retain a present zero. B reads four bytes after the flag for the
  numeric value. Q and nnn read eight bytes at 8.
* Ring-backed string and numeric pairs have strides 32 or 48. The two
  address sizes with flags use 21 and 33 bytes. TT uses strides 72
  and 56 with nested settings at 24 and 8. A first attempt at l used
  a nonempty tree with no leaf count and halted in the model. The
  retained cases put the count at 54 and up to eleven u32 keys at 8.
  The public API takes elements in traversal order.
* O embeds the [validator forms](../RE-005-node115-reference-actions/README.md).
  It uses the unit string unregister. At action 17 the same operation
  is instead an unregister key paired with nil. LL uses the thirteen
  [outcome operations](../RE-005-node115-outcome-wire/README.md).
  YY uses those same operations inside O and the six other validator
  vote keys. The first word 2^63 + 20 emits nil.
* The short label sets are constrained by the independent #115 visitor
  records in the [wave 4 census](../RE-001-node115-first-party-serde-wave4-census/census.json).
  Examples include H/R/S at 0x2878210, D/U at 0x28656c0, e/x/d at
  0x2ba3250, e/a/d at 0x2749f20 and d/v/l/a at 0x2882700.
  Out-of-range exploratory indices can read adjacent labels. In
  particular the fourth index in the F table emitted d and is
  excluded. The [scalar price visitor](../RE-001-node115-first-party-serde-thinlto-census/census.json)
  at 0x27486f0 bounds the TT scalar keys to usdtUsdcPx and nativePx.

## Validation and limits

[records.tsv](records.tsv) contains 572 cases including 210 with distinct
compact and named outputs. All 2,288 serializer calls check both data
flags and both struct modes. The [static model](../RE-005-node115-action-signing/verify.py)
verifies 1,144 first Keccak updates on the paths at 0x36c2050 and
0x36c3180. The named binary body is followed by nonce 0x0123456789abcdef
and the zero vault marker. The payload case prepends a three-item header
and the two addresses with bytes 21–40 and 41–60 in prefixed hexadecimal.
Chain selector 3 and no expiry were used. Digests are captured at
0x1536a90 with simulated recovery. The captured executable was never
started and no keys, public network or chain were used.

`src/action-wire/src/user/nested/global.rs` implements the codecs.
`user/named.rs` now checks the whole vote before accepting it as a
signing body. `tests/global_votes.rs` checks both digests, both wires,
the field and selector distinctions, 75,970 proper prefixes, additional
bytes, mixed modes, labels and counts. The signed envelope suite now
requires conversion for each of 511 rows, spanning all four forms at
all 92 indices. Multisig tests require the same for 456 child cases.
The four nested multisig forms are excluded by the admission rule.

This establishes the observed writer forms and signing routes. Native
parser acceptance and errors, execution semantics for the vote keys,
deeper tree traversal, live state and whole-component byte identity
remain separate questions. No identity gate is advanced.

Run at the root to compare the retained tables. Use `--write` only for
regeneration. [validation.txt](validation.txt) contains the offline results.

```sh
python3 -B research/work-items/RE-005-node115-global-votes/votes.py
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
```
