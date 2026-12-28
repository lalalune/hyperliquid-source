# RE-010 #3912 · VoteGlobalAction collections and TT body input

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The input is the pinned ELF interpreted as data. No node process, network
traffic, real signatures or chain state are involved.

## Evidence

Change types: non-ui

Proof of change: [replay.py](replay.py) uses the existing
[body interpreter](../RE-010-i3912-written-action-bodies/verify.py)
with its memory comparison hooks, scalar CPU setting and 8 million
step limit. The inputs change the [vote writer fixtures](../RE-005-node115-global-votes/records.tsv)
and add synthetic boundary cases. The reader at 0x38d96c0 gets selector
0, the input in [vectors.tsv](vectors.tsv) and permission for MultiSig.
For each success the interpreter captures 0x36c5720 including the selector
and 0x2bce570 in named mode. Reading the written body again gives identical
named bytes. No output bytes are masked. Rejections record the error tag
with dashes in both output columns.

* Keyed maps and arrays of pairs both produce ordered arrays. Repeated
  keys return 0xc0 even when the values differ. This includes BB.i and
  nested template keywords under LL and YY.O. Vote h refuses a zero value.
* l drops repeats. x, margin tiers and subdeployer lists retain them.
  Settlement rows with equal outcome numbers and distinct text survive
  in a consistent order. Exact repeats collapse. Sorting by the tuple
  of emitted fields fits these observations. Conflicting comparisons
  between multiple differing text fields remain untested.
* TT accepts d and o without s. Its outer record skips unknown fields.
  The five optional fields of a setting may be absent from a map. Its
  array form still requires five slots, and unknown setting keys fail.
  Scalar order places usdtUsdcPx before nativePx.
* Three accepted and two rejected synthetic MultiSig bodies exercise
  the same conversions for a child. These are framing checks only.

Test results: Before the change, 128 of the first 190 cases differed
in the named or written result. With five additional MultiSig cases,
[the Rust test](../../../src/action-wire/tests/vote_body_115.rs)
matches 105 successes and 90 refusals. It also checks both round trips.
The change is scoped to SignedBody. GlobalVote::decode and the canonical
named parser keep their original byte comparisons. This does not cover
all alternate MessagePack spellings, error messages, admission, live
execution or compiled equivalence. No gate changes.

Runtime logs: [offline.log](offline.log) records the original failure,
the replay and the complete action-wire suite.

## Replay

```sh
p=research/work-items/RE-010-i3912-vote-body-order-115
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --manifest-path src/action-wire/Cargo.toml --locked --offline -j2
```
