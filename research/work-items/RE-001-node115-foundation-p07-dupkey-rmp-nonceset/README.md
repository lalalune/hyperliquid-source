# RE-001 node #115: rmp SeqMap<Address, NonceSet> duplicate-key visitor (foundation-p07, #3906)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only; nothing from the node is executed.

## Result

One complete `.eh_frame` function of #115, 0x46fc760 (1,186 bytes, 1,070 raw-equal before relocation), equals the
post-ThinLTO body of `Pairs::visit_seq` of the duplicate-rejecting map `SeqMap<Address, NonceSet>` read through
`rmp_serde`, where `NonceSet` is a newtype over `VecDeque<u64>` deserialized `from` a `NonceSetDe` wrapper.
Every byte outside the recorded relocation fields is equal (TLS `GOTTPOFF` fields of `RandomState::new()` compared with
the psABI IE-to-LE relaxation, as in RE-001-node115-foundation-p07-dupkey-json). Two independent builds give the same
objects (offline.log). The window was unregistered on main when the census ran.

## How the element type was found

* Observation: #115 0x46fc760 sizes its first allocation with `min(hint, 0x4924)` and indexes buckets with `shl 6`, so
  the (K, V) pair is 56 bytes with 8-byte alignment. The dupkey-json harness instance it resembled most (0.956) used
  `SeqMap<Address, NonceSetDe(BTreeSet<Nonce>)>`: 48-byte pair, cap 0x5555.
* Observation: its only caller is rmp `any_inner` 0x32e4910, called from the AgentTracker MessagePack reader 0x315a860
  (l1-shared). The element reader it calls, 0x3369840, is registered (RE-008-alt-state-type-decoders, extras.json) as
  `any_inner::<TupleVisitor<Address, trackers::NonceSet>>`, and that packet models `NonceSet` as `VecDeque<u64>`
  with `serde(from = "NonceSetDe")` (Address 20 + VecDeque 32 = 56 bytes).
* Change: the harness (a copy of the dupkey-json harness) adds `NonceSetVDe` / `NonceSetV` (that model) and
  `AgentTrackerR`, an AgentTracker whose `address_to_nonce_set` is `SeqMap<Address, NonceSetV>`, read through rmp, plus a
  never-inlined lookup `l_addr_nsv` for that map (the out-of-line `IndexMap::hash` device of the dupkey-json packet).
  Only `harness/l/src/trackers.rs` and `harness/l/src/lookups.rs` differ from that packet's harness.
* Inference (not proven here): #115 AgentTracker keeps nonce sets as `VecDeque<u64>` on this path; the JSON reader
  0x2b4e850 matched with a 24-byte BTreeSet value, so the JSON and MessagePack readers may use different layouts.

## Not closed

* 0x46ff2e0 (1,251 B, also an AgentTracker rmp map visitor): a harness body here has the same length and 0.996 mnemonic
  similarity; only the roles of r12/r15 for two stack slots are swapped. Not registered.
* The other open rmp and JSON SeqMap visitors: near.py scores in offline.log.

## Reproduce

```
bash research/work-items/RE-001-node115-foundation-p07-dupkey-rmp-nonceset/build.sh $TMPDIR/pk
python3 research/work-items/RE-001-node115-foundation-p07-dupkey-rmp-nonceset/verify.py --rebuild $TMPDIR/pk/objects --self-test
```
