# RE-010 #3912 · Integer checks in the VoteGlobalAction body reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9ab3d1c89f5. Static interpretation only.

## Evidence

Change types: non-ui

Proof of change: The [writer corpus](../RE-005-node115-global-votes/records.tsv)
constructs synthetic native inputs. [replay.py](replay.py) feeds all 572
pairs of compact and named bytes back through 0x38d96c0. It calls the
[existing interpreter](../RE-010-i3912-written-action-bodies/verify.py)
with selector zero, permission for MultiSig, comparison hooks, scalar CPU
paths and an 8 million step limit. Each success continues to 0x36c5720
and 0x2bce570 and checks that the compact output reads back with the same
named bytes. No captured process or signature operation is needed.

[reader.tsv](reader.tsv) records both input modes together after asserting
identical status and bytes for each pair. An equals sign means the original
compact bytes with a zero prefix or the original named bytes respectively.
A dash marks absent output. No comparison masks are used.

* 546 pairs preserve both forms. Ten reorder text keys, including the
  lexical ordering of key10 before key2. Sixteen return 0xc0.
* Of those refusals, three contain zeros in h and three repeat keys in
  ww, xx or TT.s. The [previous packet](../RE-010-i3912-vote-body-order-115/)
  covers those cases. The ten other pairs expose eight more fields.
* [probes.tsv](probes.tsv) varies one unsigned integer at a time between
  zero and one in the first accepted named example for each path, including
  at most the first three entries of each array. All 142 one inputs pass.
  Of the zero inputs, 23 fail. Two of those create duplicate numeric keys
  in ww and xx. A single zero key is accepted in both.
* The new checks cover o, bb, jj, ooo, J.marginTableId, gg.s, tt.r,
  PP.G.E.n and the maxLeverage of every g.marginTiers row. PP.G.E.p.m,
  J.szDecimals and the lower bounds in g still accept zero.

Test results: [The Rust tests](../../../src/action-wire/tests/vote_integers_115.rs)
first disagreed on 20 original inputs and 11 individual changes. They now
match all 1,428 results through SignedBody::named and SignedBody::write.
The public writer types retain their native input domains. This comparison
does not establish all integer widths, omissions, detailed errors, other
parents of shared records or executor semantics. No gate changes.

Runtime logs: [offline.log](offline.log) includes the initial mismatches
and the final offline results.

## Replay

```sh
p=research/work-items/RE-010-i3912-vote-body-integers-115
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --manifest-path src/action-wire/Cargo.toml --locked --offline -j2
```
