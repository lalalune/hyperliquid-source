RE-002-node115-part-vendored-crates-14-state-encoders
=====================================================

23 node #115 functions on the vendored-crates part 14 list (issue #11389) that the trading-state encoder
library of RE-002-node115-trading-state-encoders compiles to. That packet's scope.txt does not include
these addresses, so it never compared them.

Observations (offline.log)
- `python3 packet.py --rebuild DIR --write` builds RE-002-node115-trading-state-encoders/harness unchanged
  (cargo +1.95.0 release, ThinLTO, 16 codegen units, RUSTFLAGS `-C save-temps`), and 23 of 23 targets match.
- `python3 packet.py`: 23 functions, 14830 bytes, 13653 raw-equal, from 10 compiled bodies. Every byte outside
  the relocation fields is equal. 51 constants and jump tables (the key literals among them) are equal,
  271 operands are recorded only, 4 of 4 negative controls are rejected.
- Callee sizes: 146 equal, 53 different. Each window with a different callee size says so in its label
  (`[callee size differs at +off]`): the body is equal, the helper it calls is inlined differently in this build.

| Kind | Windows | Component |
|---|---:|---|
| `Serialize for ReserveLegState` (3 bodies, 3 copies each) | 9 | assets |
| `Serialize for OraclePx` | 3 | assets |
| `Serialize for TwapHeapKey` | 2 | exchange |
| serde_json `SerializeMap::serialize_entry`, rmp-serde `SerializeStruct::serialize_field`, serde `BTreeSet::serialize` | 9 | foundation, dependency vendored-crates |

Method and limits
- The components of first-party types come from that packet's components.json, as in its own shard.
- That library was converted from a decoder library, so its type names, field order and keys come from the
  target through RE-010-alt-trading-state-json-trackers-and-value; they are not independent evidence (see its README).
- The library generics make no claim about their type arguments.
- Relocation fields are recorded from #115, not linked. No build control is logged here.
