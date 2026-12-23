RE-001 / issue 11390 · node 115 · drop glue rebuilt on the RE-009 base crate (rust-core-p01 list)
=================================================================================================

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only: the captured binary is read and never executed. offline.log holds the raw commands and outputs.
Worker: rust-core-p01 (part list rust-core-p01).

Result
------

One complete .text FDE compares relocation-qualified with a body compiled by rustc 1.95.0, and every relocation
field resolves equal:

| window | bytes | raw-equal | relocation fields | what |
|---|---:|---:|---|---|
| 0x1589080..0x15891d4 | 340 | 318 | 6/6 equal: _rjem_sdallocx x4, drop_in_place::<std::io::Error> 0x158a3f0 (registered), _Unwind_Resume | drop_in_place::<Result<Vec<T>, serde_json::Error>> |

Observations (binary)
---------------------

0x1589080 (only caller 0x15959f0, two calls) reads the Vec capacity at +0. The value 2^63 (the niche) selects
the error: the Box at +8 is a 40-byte serde_json ErrorImpl whose code word 1 is Io (drop_in_place::<io::Error>
at 0x158a3f0, called) and 0 is Message (Box<str> freed). Otherwise it walks len elements of 40 bytes, each
with a Vec of 24-byte String elements at +0, frees every String buffer and the element Vec, then the outer
buffer (len * 40).

Inference and limits
--------------------

- T is a 40-byte element with a Vec<String> at +0 and 16 bytes without drop glue. The stand-in Row40 has that
  layout. The real T, its field names and the caller's purpose are not identified, so credit is layout-equivalent.
- The compiled body is base::p01::drop_r::<Result<Vec<Row40>, serde_json::Error>>, an inline(never) generic
  wrapper whose body is the inlined drop_in_place; it is not a claim that the node has such a wrapper.
- Owner table (RE-001-node115-function-owners): lead crate:serde_json by its callers. The window is registered as
  component foundation, dependency rust-core (core drop glue, owner type unknown).
- Build device: io_users() gives drop_in_place::<std::io::Error> two more users in the module, so it stays
  outlined as in the node. Negative control (build.sh OUT control, without those users): drop_r compiles to
  480 B with the io::Error drop inlined, and nothing matches.

Method
------

1. build.sh copies RE-009-node115-file-utils (base::fu source, Cargo.lock; ThinLTO, 256 codegen units,
   overflow checks) to work/p01-base-probe/ws, adds p01.rs as base::p01 and replaces app/src/main.rs.
2. pack.py runs the rust-core lane matcher (RE-002-i3929-rust-core-drop-layouts/tools/relmatch.py), requires
   each target unregistered, relocation-qualified and with every relocation equal, records the control build,
   and writes bodies.bin, windows.json, the shard research/byte-windows/rust-core-p01-base-probe.json and the
   evidence pins in research/byte-windows.json.
3. tests/test_node115_p01_base_probe.py rechecks pins, complete FDE, hashes, comparison, overlaps, a one-bit flip
   at every non-relocation byte, and the control.

Replay
------

    p=research/work-items/RE-001-i11390-p01-base-probe
    (cd $p && sha256sum -c MANIFEST.sha256)
    bash $p/build.sh $TMPDIR/bp-out && bash $p/build.sh $TMPDIR/bp-ctl control
    python3 $p/pack.py $TMPDIR/bp-out $TMPDIR/bp-ctl
    python3 tools/run_tests.py --only tests/test_node115_p01_base_probe.py
