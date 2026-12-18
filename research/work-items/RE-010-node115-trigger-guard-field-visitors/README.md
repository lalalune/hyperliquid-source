RE-010-node115-trigger-guard-field-visitors
===========================================

Status: partial. Six serde-derived field-name visitors (two shapes, three copies each) equal
node #115 outside relocation fields. This narrows the exchange part list of #3919; it does not
close any identity gate.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (verify.py and jumptable.py; raw output in offline.log)
--------------------------------------------------------------------

| FDE | Bytes | Rebuilt function | Component |
| --- | ---: | --- | --- |
| 0x1829d20 | 224 | Trigger __FieldVisitor::visit_bytes | orderbook |
| 0x2fafaf0 | 224 | Trigger __FieldVisitor::visit_bytes | orderbook |
| 0x4803200 | 224 | Trigger __FieldVisitor::visit_bytes | orderbook |
| 0x182a000 | 333 | SpotGuard __FieldVisitor::visit_bytes | abci |
| 0x2fafdd0 | 333 | SpotGuard __FieldVisitor::visit_bytes | abci |
| 0x48034e0 | 333 | SpotGuard __FieldVisitor::visit_bytes | abci |

- verify.py rebuilds the harness twice (cargo, rustc 1.95.0, thin LTO, identical bodies both
  times) and compares each complete #115 FDE with the rebuilt function: 1,659 of 1,671 bytes are
  compared and equal; the 12 remaining bytes are the three rip-relative jump-table fields of the
  Trigger copies. Every 1-bit flip of a compared byte and every shift is rejected.
- The SpotGuard visitor has no relocation fields at all: its field names are immediate byte
  compares. Field 0 = spot_to_range (13 bytes), 1 = ensure_order_bucket_guard (25 bytes),
  anything else = 2 (ignored field).
- The Trigger visitor compares names by length. jumptable.py reads the 9-entry table each copy
  loads in #115: length 1 -> +0x1b (one-byte names, a bit table m=0, p=1, t=2), 4 -> +0x81 (tpsl),
  8 -> +0x41 (isMarket), 9 -> +0x9c (triggerPx), other lengths -> +0xd7 (ignored field, 3).
  The three copies have the same table layout.
- Callers in #115 (work tooling, not part of this packet): 0x18b24a0 / 0x303bb20 / 0x4887a80 for
  Trigger and 0x1a5d780 / 0x3090750 / 0x4a22f10 for SpotGuard; the Trigger callers are reached
  from rmp_serde Deserializer::any_inner windows.
- overlaps.py printed nothing after registration; main held no window on these extents.

Inferences
----------

- Trigger is the order trigger type (isMarket, triggerPx, tpsl), serialized in state with short
  names m / p / t and accepting the long names as aliases; filed under orderbook, which owns the
  order types. Earlier harnesses in the repo spell the first short name "i"; #115 compares "m".
- SpotGuard is the struct whose serializer is registered as abci Local524 (0x2d1f980,
  spot_to_range / ensure_order_bucket_guard); filed under abci with it.
- rustc emits these bodies as visit_bytes in the harness; the derived visit_str has the same code.

Unknowns and stand-ins
----------------------

Field types do not reach these functions; the harness uses bool / u64 / u8 stand-ins. The struct
names are not in #115 and are descriptive. Which of each name pair is the rename and which the
alias is not visible in the code (both arms return the same index).

Reproduction
------------

    python3 research/work-items/RE-010-node115-trigger-guard-field-visitors/verify.py
    python3 research/work-items/RE-010-node115-trigger-guard-field-visitors/verify.py --static
    python3 research/work-items/RE-010-node115-trigger-guard-field-visitors/jumptable.py
    python3 tools/run_tests.py --only test_trigger_guard_field_visitors_115.py
