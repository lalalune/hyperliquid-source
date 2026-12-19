# RE-001 · L1Map::serialize for rmp_serde, 208-byte pairs

Foundation `L1Map`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was never executed. Found from the action-wire-p02 part list (#3912).

## Result

`crate/` is a small workspace: `l` holds `L1Map<K, V>` (a `VecDeque<(K, V)>` ring while small, a
`BTreeMap` when large), its iterator and a serde `Serialize` that calls `collect_map`; `b`
serializes an `L1Map<u64, V200>` with rmp-serde 1.3.0. Built with rustc/cargo 1.95.0, release,
ThinLTO, 16 codegen units, the vendored crates of `src/` (serde 1.0.229, rmp-serde 1.3.0), it
yields one 228-byte `<L1Map<K, V> as Serialize>::serialize`.

That body equals each of 12 #115 functions of 228 bytes outside its single relocation field, the
call to `collect_map` (224 or 225 raw-equal bytes each). Placing the call destination
decoded from #115 (0x22487c0) gives all 228 bytes of 0x2d56200. CFI: 5 equal rows, no LSDA.

**One window is registered: 0x2d56200 (228 B), component foundation.** The other eleven
(0x2d56920, 0x2d57710, 0x2d57e20, 0x3c6e340, 0x3c6e6d0, 0x3c6ea60, 0x3c6eed0, 0x4da9300,
0x4da93f0, 0x4da9da0, 0x4da9e90) are listed in `comparison.json` under `copies_not_registered`.
Each calls a different `collect_map` instance, so they are copies of this body with differing callees
and are left to the registry copy job.

## Observations (binary)

* All 12 test the first word of the map against i64::MIN (`neg` / `jno`): the large variant is the
  niche of the ring capacity. The ring arm computes the two slices with stride 0xd0 (208 B).
* Both arms write the iterator words to the same nine stack slots in one merged block
  (tag 2 for the ring), then call `collect_map(serializer, &iter)`.
* 0x2d56200 is called at 0x23f9c57 by 0x23f9980 right after the MessagePack key `u` (one byte,
  0x23f9c2f) is written, so it serializes a struct field named `u`.
* The call destinations are 12 different functions (FDE starts), one per copy.

## Source shape that matters

The iterator is wrapped in a newtype (`IterWrap`) that `iter_wrap()` builds, and both `iter()` and
`iter_wrap()` carry `#[inline]`. This is the shape that the stub model of
RE-009-i3923-abci-l1map-serializers-wave2 found. The control (`--control`) removes the two inline hints and gets
a 241-byte body with a separate store sequence per arm, not 228. This packet uses the real serde and
rmp-serde code where RE-009 uses stub callees.

## Inferences and unknowns

* The key and value types are not identified; `V200` is a stand-in that only fixes the pair size at
  208 bytes. The body does not depend on them beyond that size.
* The names `IterWrap` and `iter_wrap` are ours.
* The call destination of the registered window is taken from #115 and is only checked to be an FDE
  start; its body is a `collect_map` for other key and value types than the probe.

## Reproduce

    python3 research/work-items/RE-001-node115-l1map-serialize-s208/compare.py $TMPDIR/build --build
    python3 research/work-items/RE-001-node115-l1map-serialize-s208/compare.py $TMPDIR/control --build --control
    python3 tools/run_tests.py --only tests/test_l1map_serialize_s208_115.py

`offline.log` is the raw log of two builds (same digests) and the control.
