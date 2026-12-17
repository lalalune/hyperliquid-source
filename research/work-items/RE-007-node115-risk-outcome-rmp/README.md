RE-007 node 115: risk OutcomeSpec / OutcomeEntry MessagePack serializers (10 windows)

Lane: risk (issue 3916); worked from the vendored-crates part p13 list (issue 11389), where these
functions were allocated by address proximity. Target: artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: 10 complete FDE windows newly registered (none of the extents was registered before; checked
against research/byte-windows.json, every shard, and overlaps.py), all relocation-qualified: 7,079 target
bytes, 6,559 raw-equal, 520 relocation-field bytes, 0 non-relocation differences, rebuild identical
(offline.log). Unwind (CFI) rows were not compared in this packet.

| window | FDE | role |
|---|---:|---|
| 0x2bb0220..0x2bb03ae | 398 B | OutcomeEntry, bare-H160 variant, direct Serializer<&mut Vec<u8>> |
| 0x2bb0660..0x2bb095f | 767 B | OutcomeEntry, bare-H160 variant, buffering Serializer<Vec<u8>> |
| 0x2bb1880..0x2bb1ac2 | 578 B | OutcomeSpec with deployer Option<H160>, direct |
| 0x2bb1ad0..0x2bb1e72 | 930 B | OutcomeSpec with deployer Option<H160>, buffering |
| 0x3c02f50..0x3c0324f | 767 B | OutcomeEntry, OutcomeDeployer variant, buffering |
| 0x3c04aa0..0x3c04e4e | 942 B | OutcomeSpec with deployer Option<OutcomeDeployer>, buffering |
| 0x4d797f0..0x4d79aef | 767 B | OutcomeEntry, OutcomeDeployer variant, buffering |
| 0x4d79da0..0x4d79f2e | 398 B | OutcomeEntry, OutcomeDeployer variant, direct |
| 0x4d7aa20..0x4d7ac6e | 590 B | OutcomeSpec with deployer Option<OutcomeDeployer>, direct |
| 0x4d7adf0..0x4d7b19e | 942 B | OutcomeSpec with deployer Option<OutcomeDeployer>, buffering |

Observations (from node 115 bytes; offline.log, records.json):
- OutcomeSpec writes 5 keys s, n, d, D, f: s through serialize_newtype_struct with the .rodata name
  SideMap, n and d as Strings, D from an Option tag at +0x78 with the payload at +0x79, f as f64. These are
  the keys and offsets of the OutcomeSpec of RE-007-node115-risk-question-json (0x3c050b0).
- OutcomeEntry writes 3 keys o (OutcomeSpec at +0x0, out-of-line call), f (f64 +0xa8), d (String +0x90),
  the layout of the JSON OutcomeEntry of RE-007-node115-risk-question-entry (0x3c033f0).
- Two OutcomeSpec types exist. In 0x3c04aa0, 0x4d7aa20 and 0x4d7adf0 the D payload goes through
  serialize_newtype_struct with the .rodata literal OutcomeDeployer (length 15); that callee (0x52f1510
  for 0x4d7aa20) calls impl-serde 0.4.0 to_hex_raw, so OutcomeDeployer wraps an H160. In 0x2bb1880 and
  0x2bb1ad0 the payload goes through a 3-argument call (0x226a580, 111 B) that calls to_hex_raw and
  write_str directly: serialize_some of a bare H160 (the rebuilt serialize_some<H160> is also 111 B).
- The OutcomeEntry bodies of both variants are identical code; each copy calls the OutcomeSpec of its
  own copy group (0x2bb0660 -> 0x2bb1ad0, 0x3c02f50 -> 0x3c04aa0, 0x4d797f0 -> 0x4d7adf0, 0x2bb0220 ->
  0x2bb1880, 0x4d79da0 -> 0x4d7aa20). verify.py therefore requires one address per relocation symbol
  within a copy group (packet.json group), not across the packet.
- Owner of the bare-H160 variant: 0x2bb0660 and 0x2bb0220 are called only from rmp-serde collect_seq
  0x2219e00, itself called from 0x2bb10b0, which writes the keys sots, sotq, sqts, sqp, sqpq: the
  rmp-serde serializer of the risk SettledOutcomeHistory. Both variants are therefore attributed to risk.

Build: src/node115-risk-outcome-rmp (serde 1.0.229 derive, rmp-serde 1.3.0, rmp 0.8.14 and
tikv-jemallocator 0.6.0 through the vendored path patches of the sibling risk rmp crates;
primitive-types 0.12.2 with impl-serde 0.4.0 from crates.io, pinned by Cargo.lock), rustc 1.95.0,
opt-level 3, ThinLTO, codegen-units 16, overflow checks, offline and locked. The direct instances come
from rmp_serde::to_vec of each type, the buffering instances from to_vec of a BTreeMap<u64, _> of each.

Build devices and inferences (not claims about the node source):
- OutcomeDeployer is rebuilt as a newtype over [u8; 20]. With an H160 inside (as node 115 has) this
  single-crate build inlines the newtype call and produces 578/930 B instead of 590/942 B (negative a).
  Node 115 keeps that callee in another codegen unit (0x52f1510 is far from 0x4d7aa20); that this is why
  it stays out of line there is an inference.
- TaggedName.t is a Cell<u64> as in RE-007-node115-risk-question-rmp; it is not inlined into these windows.
- Type and field names other than SideMap and OutcomeDeployer (both in .rodata) are stand-ins.
- Relocation fields are masked and resolved from node 115 for the binding check; callee identity beyond
  the facts above is not established here.

Negative controls (negatives.py, offline.log), none qualifies:
- a) OutcomeDeployer(H160): 578/930 B against 590 B.
- b) the bare-H160 variant with Option<OutcomeDeployer>: 590/942 B against 578 B.
- c) OutcomeEntry keys in the order o, d, f: 784/428 B against 767 B.
- d) no standalone OutcomeSpec instance (OutcomeSpec inlined into OutcomeEntry): 812/1253 B against 767 B.
verify.py also rejects, per window, a body with one flipped non-relocation byte and a target window
shifted by one byte (30 controls).

Replay from the repository root:

    python3 research/work-items/RE-007-node115-risk-outcome-rmp/verify.py            # committed bodies
    python3 research/work-items/RE-007-node115-risk-outcome-rmp/verify.py --rebuild  # needs rustc 1.95.0
    python3 research/work-items/RE-007-node115-risk-outcome-rmp/negatives.py
    python3 research/work-items/RE-007-node115-risk-outcome-rmp/register.py          # idempotent
    python3 tools/run_tests.py --only tests/test_risk_outcome_rmp_115.py

No gate changes. Nothing here runs the captured node.
