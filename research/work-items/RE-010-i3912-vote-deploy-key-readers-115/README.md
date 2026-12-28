# RE-010 #3912 · Vote and HIP3 name readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base a97b776c262. Offline static instruction interpretation. No captured
program ran.

## Which name readers belong to the action enums?

The [previous packet](../RE-010-i3912-vote-deploy-selectors-115/offline.log)
shows 21 selectors each making two visit_bytes calls into 18 readers
outside the action-wire register. This review covers those destinations
and the corresponding field and variant readers for eleven ordered key
sets. The [risk](../RE-001-node115-risk-binary-inventory/inventory.tsv),
[exchange](../RE-010-node115-exchange-binary-inventory/inventory.tsv)
and [orderbook](../RE-006-node115-orderbook-binary-inventory/inventory.tsv)
inventories already record 40, 10 and 13 R1 decisions for action-wire.
All three use the [shared review](../RE-001-node115-ownership-rules/answers-round-3.tsv).
Eleven decisions are strong and 52 probable.

The old action-wire inventory left 57 undecided. It assigned the other
five by nearest type-naming callers. At 0x28807e0, 0x4690b30 and
0x5358af0 the callers name UniqueKeyState. The actual inputs G and P
return indices 0 and 1 and the diagnostic array is the SetGossipPriority
array. At 0x46959c0 and 0x50b9cb0 the callers also name
ValidatorL1VoteTracker. The reader accepts D, Q, C, P, G, O, E in
that order. The named callers consume the action types.

| Type | Readers | Keys in index order |
| --- | ---: | --- |
| SetBole | 10 | e, r, b, btp, P, Ps, mu, f, t, dp, du, pmv, pma, pmu, rl, mbs, adl, ri |
| SetBole Reserve | 2 | t, l, y, b, s, ub, us, Mp, mp |
| SetBole RateLimit | 5 | pmdl, pmln, pmbm, ubgln, ubglm, ubuln, ubulm |
| GasAuctionChange and GossipPriorityGasAuctionChange | 6 | D, E |
| Hip3StarOperation | 5 | proxy, setOracle |
| SetGossipPriority | 6 | G, P |
| SetGossipPriority Params | 5 | g |
| SetUsdcEvmContract | 8 | l, L, i, d, b, o |
| SetUsdcEvmContract Link | 5 | a |
| SignatureTrackerName | 8 | d, v, l, a |
| ValidatorL1VoteAction | 3 | D, Q, C, P, G, O, E |

## Boundaries and results

[verify.py](verify.py) reads the original unlinked object records,
checks every operand and fills the 311 four-byte fields at the observed
destinations. The 14,743 placed bytes and 63 unwind records match
without masks. Every one-field corruption fails. The 36 visit_bytes
and 27 visit_str bodies already had matching windows. This change
resolves ownership and adds no whole-program byte credit.

The SetBole byte readers use three first-character jump tables in one
section. Lengths 2, 3 and 1 use 35, 16 and 37 entries at offsets 0,
140 and 204. The verifier checks each table against its own base and
verifies that all 1,182 jump slots across the packet land on instructions.
The array pointers, lengths and bytes are checked separately.

The [10,756 trials](offline.log) include every listed name, every
one-byte ASCII input, truncated and bit-changed names and appended NUL.
Successful inputs give the expected index. The single-field JSON
readers return zero or an error pointer in rax. Other JSON results
use an output pointer. MessagePack success has tag 9. The replay hooks
borrow ASCII data for lossy conversion and supply synthetic errors after
checking the offending key and the complete diagnostic table. Invalid
UTF-8 conversion, allocated errors, full payload semantics, helper
identity and independent linking stay open. No gate changes.

## Replay from the repository root

~~~sh
p=research/work-items/RE-010-i3912-vote-deploy-key-readers-115
python3 -B "$p/verify.py" | diff - "$p/offline.log"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
~~~
