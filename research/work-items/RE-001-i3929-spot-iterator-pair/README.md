# RE-001 #3929 · Two spot iterators and their cleanup paths

Static Linux x86-64 hl-node #115 analysis, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. This replays the unplaced rustc 1.95.0 ThinLTO
section at [4951, 5181) in RE-004-node115-spot-owner-linked/bodies.bin.
That packet documents the two builds and LSDA. No new build or execution.

The complete 0x2313440..0x2313526 FDE has ten direct calls and a tail
jump in four registered callers. The verifier decodes each of those
callers and checks the full set of direct transfers to this function.

* 0x22fe930 advances RBX by 344 before the tail jump at 0x22fe974 and
  again on the separate unwind path before the call at 0x22fe986.
  The next field at 688 follows two such intervals.
* 0x2359710 passes stack addresses +80 and +424. Their difference
  independently agrees with both R14 increments on the two exits.
* 0x22b3d40 and 0x2315e80 each supply one additional call.

Inside the function the normal path visits the iterator at +208,
then +0 and +104 subject to tag checks. The landing pads can resume
at +0 or +104. Five calls to the registered advance at 0x2444c50
each have a back edge to the corresponding argument setup. The
104-byte spacing describes inner states, while 344 describes the
enclosing pair's element spacing. The rest of the layout is unresolved.

203/230 raw and 198/198 outside eight compiler fields. Require exact
destinations including the resume and two indirect panic calls. All
230 one-bit edits must break the stable comparison or an edge. No
credit for callers, advance, unwind data or whole-image placement.

From the checkout root with Capstone and the pinned index

    a=research/work-items/RE-001-i3929-spot-iterator-pair
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_spot_iterator_pair_115
    python3 tools/byte_window_overlaps.py

Initial registration used verify.py --emit and make catalogue.
