# RE-008 / #3926: node #115 MessagePack serializers of the vote trackers (12 windows, 9,906 B)

Target: Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only. The node and
the harness are never run.

## Question

Which serde types produce the remaining tracker, unique-key and policy encoders that sit between the
68 windows of RE-008-node115-consensus-identity-batch-31, and do they match whole?

## Observations (offline.log)

- 12 complete .eh_frame FDEs equal a whole function of the harness outside its own relocation fields:
  9,402 of 9,402 non-relocation bytes, 4 distinct compiled bodies.
- Every relocation is decoded in node 115 and checked against its harness meaning. One harness callee maps
  to one function start in the node inside each window. Each string operand has the same bytes as the harness
  constant.
- The encoder at 0x2758030 (copies 0x420ce30, 0x58dcd30) writes a two-entry map or array with keys q and i,
  each an f64. The 903-byte tracker encoders 0x28a8660, 0x36855e0 and 0x5370ba0 call it for key hsc.
- Callers give the owner: the state fields vtg and validator_l1_vote_tracker. All 12 are registered to
  consensus like their batch-31 siblings. targets.json records the path for each window.

## New in this packet

- HardQuorumPolicy { q: f64, i: f64 }: the policy of the trackers whose hsc is not an empty array.
- The 903-byte (Vec) and 624-byte (BufWriter) trackers with that policy and 40-byte map rows.
- The Vec form of UniqueKeyState<VoteGlobalAction> (1,021 B).
- The harness is the batch-31 harness plus the types above. It also builds 11 further instances that another
  packet registered first as exact copies. They are not listed or credited here.

## Inferred, not proven by these bytes

- Type names other than the authenticated keys, and what q and i stand for.
- The element types B12, B20, B32, B40, B64, B72, B96, B104 and V134 are size stand-ins whose own encoders
  stay out of line. Only their sizes and the calls are compared here. The node functions called in their
  place are listed in records.json and are not claimed.

## Method and limits

bodies.bin holds the harness bodies with every relocation field zeroed. No node bytes are copied into it.
The comparison is relocation-qualified: callees are identified by address and role, not linked.
The callees (collect_seq instances and element encoders) are separate functions, many still uncompared.

Reproduce: python3 -B research/work-items/RE-008-node115-vote-tracker-rmp-serialize/verify.py --build
Controls: the same script with --controls. Renaming a key, changing a field type, changing a row size
and building at opt-level 2 each lose windows.

Next: the collect_seq instances these bodies call, and the 687, 841 and 897-byte owners of
validator_l1_vote_tracker.
