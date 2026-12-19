# RE-007 #3916 · Mode and result use at the net value reader

Static Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Risk. The source is the independent Rust 1.95.0 thin-local section
[670,1280) from RE-007-node115-risk-ntl-value-readers/bodies.bin.
The pinned companion records identify the build, fields and original
negative controls. No new build or target execution.

The ELF RELATIVE entry at 0x64e7178 resolves to 0x447c3b0.
Scan .text for direct RIP-relative FF 15 calls through that slot.
Require a decoded call boundary in a containing indexed FDE. The
17 sites in 12 callers all set EDX to four immediately beforehand.
The verifier records the following three instructions at each site.

| Immediate use of RAX | Sites |
|---|---:|
| Test followed by positive conditional move | 4 |
| Copy to RCX and negate | 3 |
| Compare with the minimum signed 64-bit value | 3 |
| Sign test and nonpositive branch | 5 |
| Save to RBP before address calculation | 2 |

Three callers contain both the negation and minimum comparison.
These uses support a signed result and narrow the observed mode
without assigning it a business meaning. The scan excludes indirect
register calls, tail jumps and calls outside decoded FDEs. Units,
the option byte and original types remain unresolved.

The complete 0x447c3b0..0x447c612 FDE has 495/610 raw and 490/490
stable bytes equal. For each of the 30 fields recover the symbol
address as field address plus signed displacement minus RELA addend.
The fields at +58 and +358 have addend 116. Both name the same base
0x64fda80 as the two ordinary references, with an effective offset
of 120. Require all target bindings and reject one flip at every
byte. No caller, data or additional helper credit.

From the root with the pinned index and Capstone

    a=research/work-items/RE-007-i3916-net-value-mode
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_net_value_mode_115
    python3 tools/byte_window_overlaps.py

Generation used verify.py --emit followed by make catalogue.
