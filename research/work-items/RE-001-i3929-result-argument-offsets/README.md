# RE-001 #3929 · Two offsets into the shared Result writer

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / vendored-crates. Reuse the unplaced serde_core section from
[clocked writers](../RE-001-node115-clocked-writers/result.sh) and compare
with the separate symbol in [consensus error fields](../RE-001-node115-consensus-error-fields/).
Both archives agree on the code, field locations, kinds, addends and
bindings despite their different symbol suffixes. Count one dependency
extent at 0x59f6ce0..0x59f6f93. No new build or first-party claim.

The two callers copy rdx to r15, load through +16 and then advance
the pointer. At 0x50e8292 the argument has advanced by 24 and at
0x50e8765 by 80. The compare at entry +8 reads a byte at argument +8,
placing it at 32 or 88 from the respective loaded base. The archived
alternative with a +12 comparison fails at fixed offset 10.

The equal-to-two path loads the first word and forwards that value
to 0x5a72eb0 after writing Err. The other path preserves the original
address in r15 and passes it to 0x4faea70 after writing Ok. A zero
return from either writer reaches the common closing brace path.
The callers also check for zero with separate continuation addresses.
These observations leave the full layouts and runtime values open.

632/691 raw bytes and all 631 stable bytes match. Check the 15
four-byte displacements separately and flip one bit at each of 691
positions. The target is read only as data.

From the repository root with the pinned index and Capstone

    a=research/work-items/RE-001-i3929-result-argument-offsets
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_result_argument_offsets_115
    python3 tools/byte_window_overlaps.py

Initial generation used verify.py --emit followed by make catalogue.
