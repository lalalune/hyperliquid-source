# RE-008 #3926 · Timeout reception in ring and tree storage

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Consensus. Base 5f458bbb3d. Can one typed build reproduce the collection
helpers and preserve the ordering of the two signer updates?

## Where the writes occur

The [signer-round trace](../RE-008-node115-hotstuff-vote-and-qc/timeout-signer-round/)
and the [logical handler](../../../src/node115-consensus/src/voting.rs)
establish the earlier branch model. This comparison uses physical ring
and tree collections, with 224-byte messages in 248-byte timeout rows.

At 0x2e08d30 the unsigned comparison of the two certificate rounds can
return before admission. After admission, a certificate advance returns
before either insertion. Otherwise the word at the signer entry in
state +0x988 becomes the larger of its old value and the smaller of the
local and remote rounds. The timeout map at +0x818 keeps the full remote
round, including when that number exceeds the local round.

The store converts a tree below 32 rows to a ring. A ring miss at 64 rows
promotes to a tree. Replacing an existing key does not trigger that
promotion. A ring hit and a tree hit reach the replacement copy through
0x2e09605. The final check at 0x2e097b2 follows the writes.

## Comparison

The full receive symbol spans 3,090 bytes. The node FDE at
[0x2e08b90, 0x2e098d2) spans 3,394. The respective exception tables
have 22 and 21 entries. No placement, aligned credit or gate change.

The rebuild follows eleven call roles by symbol in the object and checks
the corresponding direct node edges. Five distinct existing helper
windows agree on every byte outside relocation fields and on unwind.

| Helper | Node | Fixed equal | Whole length |
| --- | --- | ---: | ---: |
| Ring search, twice | 0x24cbe80 | 457 | 477 |
| Tree clone | 0x2467470 | 1,202 | 1,302 |
| Ring clone | 0x24ed2b0 | 879 | 923 |
| Ring insertion | 0x24bab70 | 242 | 282 |
| Vacant tree insertion | 0x26da020 | 378 | 430 |

The signer word's entry function differs at 35 fixed positions in 1,103
bytes. The default insertion is 275 bytes against 255. These comparisons
concern the objects in this build. They leave the existing helper windows
untouched. In records.json, calls contain a Rust instruction offset,
a role, a node instruction VA and its destination. Call order is static
code order. Only the rebuild verifies the compiler symbols and helper code.

## Reproduction

Run from the repository root on Linux x86-64 with Rust 1.95.0 and Capstone.

```sh
python3 -B research/work-items/RE-008-i3926-timeout-store/verify.py --rebuild
PYTHONPATH=tools:tests:. python3 -B -m unittest -v test_consensus_timeout_store_115
```

The checker reads the node as data and rejects 41 changed instruction
sites. Only the synthetic Rust test binary runs. The first 10,560 cases
include 2,880 ignored messages, 3,840 admission errors, 960 certificate
advances, 1,440 post-store errors and 1,440 post-store successes.
Another 720 cases vary the signer map's backing, size and unsigned round
values around the high bit. The tests use independently calculated branch
expectations. Admission and quorum decisions are scripted. Certificate
processing models the highest-round update and the advance branch only.
No signature checks, stake computation, timers, network or node execution.

MIT. Uses the allocator scaffold from [batch 22](../RE-008-node115-consensus-identity-batch-22/),
the types from [batch 23](../RE-008-node115-consensus-identity-batch-23/)
and the repository's [hybrid map](../../../src/node115-base/src/l1_map.rs).
