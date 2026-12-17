node115-overflow-event: node 115 checked-arithmetic event recorder

overflow_event(kind) (node 115 0x4524e40, GOT slot 0x64e4ea8, 1047 call
sites) records the caller's file and line for a kind byte in a global
parking_lot RwLock inside a LazyLock. AdaptiveMap<K, V> is the generic map
behind it: a VecDeque while small, a BTreeMap from 64 entries, and back to a
deque below 32 (0x3cded00 is the AdaptiveMap<u8, Site>::insert instance).

Evidence: research/work-items/RE-001-node115-overflow-event-identity
(0x4524e40 overflow_event and 0x4524c20 reset relocation-qualified;
0x3cded00 not matched). MIT licensed.
