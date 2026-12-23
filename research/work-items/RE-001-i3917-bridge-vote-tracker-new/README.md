# RE-001 #3917 · l1_vote_tracker state constructor (0x3f0e380, relocation-qualified)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

One newly registered window (first `bridge`, now `l1-shared`: see Owner), 0x3f0e380..0x3f0e460, 224 bytes. It is relocation-qualified, not raw-equal:
200 bytes are equal outside 6 operand fields, and every operand is bound to its #115 destination (callee or GOT
slot value). `verify.py` rejects each of the 224 single-byte flips and each omitted operand. Output: `offline.log`.

## Source (probe/votes/src/lib.rs)
```rust
pub struct Tracker { pub name: String, pub a: f64, pub b: f64, pub votes: L1Map<u64, Vec<String>> }
impl Tracker {
    #[inline(never)]
    pub fn new(name: &str, a: f64, b: f64) -> Self {
        Self { votes: L1Map::default(), name: name.to_string(), a, b }
    }
}
```
`L1Map` is the node115-base `l1_map.rs` (small `VecDeque` / large `BTreeMap`), copied unchanged into the probe.
rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, codegen-units 16, jemalloc symbols (`probe/support`).

## Observations (target)
- The only caller is 0x3691520 (call at 0x3691e10). It passes the 15-byte string `l1_vote_tracker` (0x79d37c) and two
  f64 read from +0x30/+0x38 of a record.
- The body writes `String` at +0x0, f64 at +0x38 and +0x40, and an empty L1Map (`{0, 8, 0, 0}`) at +0x18. It builds
  the map on the stack before copying the name, and its landing pad drops the map with 0x36d72f0 (registered L1Map
  row drop). So the map initializer comes first in the struct expression, and its drop is not inlined.
- The f64 stores come before the map copy. That order follows the struct's field declaration order (name, a, b,
  map), not memory order. Declaring the map second gives 55/59 equal instructions; a value type without drop glue
  removes the landing pad (42/59).

## Inferences and unknowns
- The registered `VoteTrackerInner` serializers (RE-001-i3917-bridge-vote-tracker-serializers) write `name` (String at
  +0x0) and `i` (an L1Map at +0x18), the same layout. That suggests this is that tracker's constructor, with the two
  f64 fields not serialized. This is not proven. The type names, the map's key/value types and the field names are
  stand-ins. Only the layout and the drop destination are bound.

## Owner (bridge-lead, 2026-12-23)

- Observed: the only direct caller is 0x3691520..0x36920b4 (unregistered; owners.tsv lead foundation, inlined-location). It
  passes the text `l1_vote_tracker` (0x79d37c, length 15) to 0x3f0e380, moves the 0x48-byte result into a larger map row
  (0x3f1a030 insert, 0x3f1a7c0 lookup) and passes that row (r12) as the tracker to 0x3f0e460 at 0x3691f51. 0x3f0e460 calls
  0x368eeb0, the registered l1-shared two-kind raw signature tracker add (`raw_signature_tracker.rs:231`).
- Observed: the object 0x3f0e380 builds has `String` at +0x0 and an L1Map at +0x18, the layout the registered l1-shared
  RawSignatureTracker serializers read (`name`, `i`). No bridge function calls either window, and neither loads a bridge string.
- Inference: both functions belong to the l1 RawSignatureTracker type (`l1/src/raw_signature_tracker.rs`, owner l1-shared in
  type-owners.tsv), not to Bridge2. The component in `verify.py` and the registry row is therefore `l1-shared` (was `bridge`);
  the window id is kept. The old owner and label are in ../RE-001-node115-function-owners/moved-windows.tsv, and
  ../RE-001-node115-function-owners/bridge_moves.py checks the caller, string and callee facts above.
- Unknown: whether the two f64 fields at +0x38/+0x40 are serialized; the type name of the outer row.
