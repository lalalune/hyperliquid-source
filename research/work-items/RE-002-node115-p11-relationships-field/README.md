# RE-002 node #115: OrderCore's Relationships field writer over rmp-serde (p11)

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and a Rust rebuild; nothing from the node is executed. No gate change.

## Result

Three complete .text FDEs, 462 B each (1,386 B), equal in every byte outside their relocation fields to one compiled
body (1,239/1,386 raw-equal). These are NEW windows: none of the three extents was registered on main when this packet
was written (checked after `git fetch`; `overlaps.py` prints nothing). Shape d43a952298.

| target | caller FDE (unregistered) | collect_seq callee | write_str | write_uint |
| --- | --- | --- | --- | --- |
| 0x260dfe0 | 0x25dd010 (1096 B), call at 0x25dd23c | 0x2218260 | 0x25e8750 | 0x25e9c70 |
| 0x44fa1f0 | 0x449add0 (1062 B), call at 0x449afc8 | 0x4142ce0 | 0x41c6110 | 0x3d517e0 |
| 0x520b3a0 | 0x5195dd0 (1062 B), call at 0x5195fc8 | 0x52b5970 | 0x57cf860 | 0x57d00b0 |

Compiled function: `<rmp_serde::encode::Compound<W, C> as SerializeStruct>::serialize_field::<Relationships>`
(serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.14, rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units),
with `Relationships::serialize` inlined into it and the key folded in.

## Observations (from the target)

* Each copy writes the one-byte key "R" only when the serializer's struct-map flag (byte +0xb) is set, then a map or
  array header of length (c non-empty) + (p is Some) + (s is Some), then up to three fields with keys "c", "p", "s":
  c through rmp-serde `collect_seq` (registered, RE-002-i3929-rmp-seq-layouts) over the Vec at +0x20 (length at +0x30),
  p and s through rmp `write_uint` from the Option<u64> values at +0/+8 and +0x10/+0x18.
* The key literals of all three copies (R, c, p, s) equal the compiled ones (12 operands checked); the direct calls
  land on FDE starts (8 with the compiled callee's length, 19 with another length: element writers and helpers of
  the real build). The function takes the serializer itself (argument-promoted) and returns nothing in rax, as the
  compiled body does.
* Each copy has one caller, a 1,062-1,096 B serializer that writes the keys t, S, r, s and l itself and calls further
  field writers (0x260ef80, 0x260e230, 0x260de50 for the first). That is the field set of `OrderCore` in the
  type library of RE-002-node115-trading-state-encoders.

## Source and the one change

`harness/` is a frozen copy of `research/work-items/RE-002-node115-trading-state-encoders/harness` as of commit
14735f5a6e (that harness keeps changing; its digest is pinned in `HARNESS_SHA`). `rebuild.py` copies it and removes one line from `l/src/book.rs`: `all::<Relationships>();`, the harness's own direct use of
`Relationships`. Without that line `Relationships::serialize` has one caller per serializer, gets inlined into the field
writer, and the field writer becomes too large to inline into `OrderCore::serialize`. With the line (control
`CONTROL=unpatched`) no FDE matches. This is a build device about callers in the harness, not a claim about the node
source. Type and key names come from that packet (which takes them from the target); they are not independent evidence.

## Other matches in the same build (recorded, not registered here)

`PROBE_ALL=1` (offline.log) also matches four larger functions that other part lists hold and that the unpatched
build matches too (earlier probe, not logged): 0x2d56d70 (210, L1Map serialize), 0x36c7110 (960, ValidatorState),
0x5afdc80 (690) and 0x5afdf40 (403, FinishedDeposit). They are left to their owners. The 1-6 B matches are too short to
identify anything.

## Attribution

Owner table (RE-001-node115-function-owners): 0x260dfe0 unknown; 0x44fa1f0 lead component:vaults and 0x520b3a0 lead
component:action-wire, both by inventory only. The code is the rmp-serde generic with an inlined derive of a first-party
order-book type (components.json of the source packet maps Relationships to `orderbook`). Registered as component
`foundation`, `dependency: vendored-crates` (`vendored-crates:rmp_serde`); no first-party credit.

## Reproduce

```
python3 research/work-items/RE-002-node115-p11-relationships-field/rebuild.py
python3 research/work-items/RE-002-node115-p11-relationships-field/rebuild.py --build NEW_EMPTY_DIR
CONTROL=unpatched python3 research/work-items/RE-002-node115-p11-relationships-field/rebuild.py --build NEW_EMPTY_DIR
python3 tools/run_tests.py --only tests/test_p11_relationships_field_115.py
```

The first line replays the stored bodies (no build); the second builds from scratch and must reproduce them. The build
lays out the fixed directory `/tmp/node115-p11-relationships-field` (links to the checkout's `src` and two vendored
packets, plus the patched copy) because Cargo hashes path dependencies into crate names; it is removed afterwards.
[offline.log](offline.log) has the commands and outputs behind every number here.
