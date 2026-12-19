# RE-001 #3929 · Pretty JSON entry loops for oh and dvp

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation, rust-core. Static analysis only.

RE-001-node115-pretty-time-deques registered the callbacks. This extends
that work to their two previously unregistered callers using the pinned
caller_comparison.source_hex compiler sections from census.json. The
earlier packet documents the clean Rust 1.95.0 ThinLTO builds. This replay
extracts those archived sections and checks each against the indexed ELF.

| Key | Writer site | Complete entry FDE | Callback twice | Width |
|---|---|---|---|---|
| oh | 0x3d2db34 | 0x4662170..0x4662532 | 0x3d52ea0 | 40 |
| dvp | 0x44d2898 | 0x4668a60..0x4668e22 | 0x3d53b20 | 80 |

The swapped sections disagree at exactly eight offsets. Shifts at +166
and +174 scale the two endpoints by 8 or 16 before multiplication by
five. At +188 the reverse shift and multiplication by the inverse of five
modulo 2^64 recover the first slice count. The shift at +378 scales the
wrapped count. The two pointer increments (+344, +408) and negative
byte deltas (+356, +423) independently encode the same width. The
arithmetic model checks all valid heads and lengths for capacities 1–32.
It does not establish original type names or full serializer behavior.

Both functions match at 883/962 raw and 882/882 non-relocation bytes
each. Check all 40 field destinations, including both calls per writer.
Flip one bit per byte and require a failed stable comparison or changed
destination. No new callback credit or placement claim.

From the repository root with the pinned index and Capstone available

    a=research/work-items/RE-001-i3929-pretty-entry-strides
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_pretty_entry_strides_115
    python3 tools/byte_window_overlaps.py

Generation used verify.py --emit followed by make catalogue.
