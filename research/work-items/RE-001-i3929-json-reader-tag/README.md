# RE-001 #3929 · Distinguishing two 277-byte JSON reader instances

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / vendored-crates. Replay the serde_json::de::from_trait
section in [heartbeat config](../RE-001-node115-heartbeat-config/).
The [time lock packet](../RE-012-node115-time-lock-readers-50dad90/)
compared this helper and credited the caller. Register just the dependency
at 0x5258aa0..0x5258bb5 here.

At 0x50dccae the caller supplies rsp+0x60 as output. The subsequent
byte read at rsp+0x8d is 45 bytes into that output. It compares against
2 and writes either 2 or the original tag to the same offset in the
outer result. The callee tests this byte after the visitor returns and
sets it on trailing-input failure. Both displacements distinguish
the existing +8 instance at 0x52580d0, at fixed offsets 80 and 227.
The visitor also changes from 0x5265790 to 0x526b810.

The unsigned upper bound precedes the x86 bit test. Enumerate all
256 inputs with the register bit index reduced modulo 64. The guard
excludes aliases such as 73 for tab. Only 9, 10, 13 and 32 advance
the whitespace scan. Both cleanup edges resolve through 0x64df4a0
to 0x635de30. The target was read as data only.

260 raw bytes and all 257 stable bytes agree. Resolve the five object
fields and check a one-bit mutation at each position.

From the repository root with Capstone and the pinned index

    a=research/work-items/RE-001-i3929-json-reader-tag
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_json_reader_tag_115
    python3 tools/byte_window_overlaps.py

Initial generation used verify.py --emit followed by make catalogue.
