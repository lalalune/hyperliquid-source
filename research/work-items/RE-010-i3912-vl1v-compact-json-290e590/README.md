# RE-010 #3912 · 0x290e590 is the ValidatorL1VoteAction compact JSON writer (identified; no match yet)

Component action-wire. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis and locally compiled Rust only.

- Claim status: observation (extent, key literals, callees, caller chain, re-derived by verify.py); inference (type and serializer
  named from those); unresolved (no compiled body matches; no window is registered by this packet).
- Scope: the single #115 FDE 0x290e590..0x290f3c2 (3,634 B), on the action-wire part lists. Excluded: its callees, the pretty
  sibling 0x290fc40, the other compact copy 0x2ee2f60 (already registered by harness-rematch-03).

### Observations (verify.py, records.json)

- The FDE loads the variant keys D, G, C, P, Q, O, E and the E field names token, technicalStaker, treasuryStaker,
  treasuryEvmAddress, evmRebalanceContract, in that code order, and writes '{', '"', ':', '[' bytes inline into a Vec
  (cap/ptr/len at [writer], [writer+8], [writer+0x10]) reached through [rsi]: serde_json Serializer<&mut Vec<u8>>, compact formatter.
- Callees: 0x231e050 (reserve, 45 calls), 0x25bf330 (escaped string contents, 10), 0x26310e0 (hex raw writer, 2),
  0x259da10 (struct-variant Address field, 2), 0x29463e0 (35 B wrapper that tail-jumps to 0x259da10, 2), 0x25a0120
  (serialize_entry, 1), 0x2946730 (struct-variant end, 1), 0x29032d0 (OutcomeDeployOperation writer, 1).
- One caller, 0x2629816 in 0x26296d0 (serialize_newtype_variant). 0x26296d0 is called at 0x28f83f3, offset +0x1743 of the
  VoteGlobalAction copy 0x28f6cb0. The same offset in the registered VoteGlobalAction body 0x28f3eb0 calls 0x2614de0.
  In src/node115-alt-trading-action-serialize this matches VoteGlobalAction::YY(Option<ValidatorL1VoteAction>).

### Comparison (compare.sh, offline.log)

compare.sh builds the bin containers of the RE-010-i3912-direct-action-serializers harness (rustc 1.95.0, ThinLTO,
opt-level 3, overflow checks, locked vendored crates) and diffs every ValidatorL1VoteAction serializer over 2,000 B against
the target, after masking call/jump/rip operands. With 16 and with 32 codegen units the closest body is 3,414 B, with 49
removed and 101 added normalized instructions. Its callee set is the same as the target's.

Where they differ (inference from the diff): in #115 the D, G and C arms reload the writer pointer before loading the String
ptr/len from self, while P loads the fields first. In the harness every arm loads the fields first, so the G and P arms share
one tail after the key literal; #115 keeps a separate G tail (one extra escaped-key write and three extra reserve blocks).
The E arm agrees instruction for instruction.

Negative results kept in the worker notes (scratch builds, not reproduced here): codegen units 1 to 6, 8, 12, 24 and 64
give no closer body; reaching the writer only through VoteGlobalAction::YY gives the same 3,414 B; serde(transparent) on
PerpCoin and TokenName and an instance inside the library crate (2,473 B, quoted-string writer out of line) are further off.

### Reproduce

    p=research/work-items/RE-010-i3912-vl1v-compact-json-290e590
    python3 $p/verify.py --self-test
    bash $p/compare.sh work/vl1v-c16 16
    (cd $p && sha256sum -c MANIFEST.sha256)

No gate change. Next: find the type or source shape that makes the D/G/C String loads come after the writer reload.
