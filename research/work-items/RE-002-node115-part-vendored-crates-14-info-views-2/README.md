RE-002-node115-part-vendored-crates-14-info-views-2
===================================================

One node #115 function on the vendored-crates part 14 list (issue #11389): 0x2eb8dd0 (2,723 bytes), the serde
`Serializer::collect_seq` loop that writes `PerpMeta.marginTables`, an `L1Map<MarginTableId, MarginTableDesc>`, as
`[[id, table],...]` with serde_json's compact formatter. Upstream serde code (dependency vendored-crates)
instantiated over an info-api type, attributed to info-api.

Chain in node #115 (all registered elsewhere, not credited here): PerpMeta writer 0x2f18910 calls the
serialize_entry 0x2ec6470 (call 0x2f18992), which calls this loop (0x2ec65d4). The loop calls
`<u32 as Serialize>::serialize` 0x2ede440 for the key (twice) and the MarginTableDesc writer 0x2f13b90
(description, marginTiers) for the value.

Layout read from node #115: B-tree leaf with parent at +0x210, 11 four-byte keys from +0x218, parent_idx +0x244,
len +0x246 and edges from +0x248 (0x2eb8dd0 operands), so the key is 4 bytes and the value 48 bytes
(`MarginTableDescView { description: String, margin_tiers: Vec<MarginTierView> }`).

What decided the match
- The views crate of RE-002-node115-part-vendored-crates-14-info-views (`views.rs`, built as its own crate on the
  trading-state encoder library), extended with `PerpMetaView` and `BoleAccountHealthView`.
- The key is a newtype `MarginTableId(pub u32)` with derived Serialize. With a bare `u32` key the same loop
  compiles to 2,705 bytes with a different register allocation (scratch run, not in offline.log).

Not matched: 0x2eae410 (2,698 bytes), the same kind of loop for `BoleAccountHealth.tokenToState`
(`L1Map<usize-sized key, 48-byte BorrowSupplyPair>`; key written through 0x2ee1ee0, value through 0x2f0f940).
Scratch runs: a newtype key gives 2,723 bytes, a bare `usize` key 2,783 bytes; the target unrolls the B-tree
descent, which neither build does. This packet's views keep the bare `usize` key, the build in which
0x2eb8dd0 matched.

Observations (offline.log)
- Control, `--plain` (control edits only, no views crate): 0 of 1 match.
- `--rebuild DIR --write` and `--rebuild DIR`: 1 of 1 matches, and the rebuilt body equals the stored one.
- `python3 packet.py`: 1 function, 2,723 bytes, 2,649 raw-equal; every byte outside the relocation fields is equal;
  callee sizes 14 equal, 0 different; 3 of 3 negative controls rejected.

Limits
- Relocation fields are recorded from node #115, not linked. Field types other than sizes are stand-ins.
