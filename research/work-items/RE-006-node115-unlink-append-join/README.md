# RE-006 node #115: unlink and ring-append joined in the insert/match twins

Status: partial mapping packet for the orderbook (RE-006) mapped gate. No gate change.

## Observations

- verify.py decodes every rel32 near call inside the FDE extents of the four insert/match twins named in
  [RE-006-node115-book-ring-append](../RE-006-node115-book-ring-append/README.md)
  (0x5901dd0, 0x5905cf0, 0x5909b30, 0x590da50).
- Each twin makes exactly one call to an unlink wrapper and one call to a ring-append twin, and the unlink
  wrapper call comes first in address order in all four (records.json, unlink_before_append).
- The four unlink wrappers are 0x58e1400 and 0x58e1f40 (2868 B each, calling the unlink body 0x58dfbc0) and
  0x58e2a80 and 0x58e36c0 (3136 B each, calling 0x58dff20). These are the only direct callers of the two
  unlink bodies of [src/node115-book-order-unlink](../../../src/node115-book-order-unlink/README.md).
- Pairing: the 16153 B twins call the 3136 B wrappers (unlink 0x58dff20) and ring_append_a (0x5911890);
  the 15921 B twins call the 2868 B wrappers (unlink 0x58dfbc0) and ring_append_b (0x5911b30).
- Control: verify.py --self-test corrupts one byte of the first unlink-wrapper call displacement and
  requires that edge to vanish.

## Inferences

- The insert/match transition removes a resting order (unlink, via a wrapper) before it registers the
  incoming remainder in the ring (append). This is the cancel/replace style join that issue #3915 names as
  the first bounded step. Address order is not execution order: the CFG between the two sites is not traced.
- The two size classes look like two monomorphizations (two sides or two key types), each pairing one
  unlink body with one append twin.

## Unknowns

- The wrapper bodies (2868/3136 B) are not decoded: free-list, level and event handling inside them are open.
- Whether both calls happen on one path, and with which arguments, needs a CFG and data-flow trace.
- No byte identity is claimed here.

## Reproduce

    python3 research/work-items/RE-006-node115-unlink-append-join/verify.py --self-test
    python3 -m unittest tests/test_unlink_append_join_115.py
