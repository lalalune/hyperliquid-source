# RE-005 #3907 · Range field dispatch and short writes

Component serialization, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 2fbe341173b161355d9992ac3e058aefd1ae8ff1.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0.
Only the independent Rust executable runs natively. The interpreter reads
the authenticated ELF as data. No Cargo dependencies or external input.

    p=research/work-items/RE-005-node115-serialization-behavior-emulation/range-fields
    mkdir -p work/i3907
    for n in range3 range4; do
        rustc --edition 2024 -O "$p/probe.rs" -o work/i3907/$n
        python3 -B "$p/replay.py" work/i3907/$n >work/i3907/$n.log
        cmp "$p/offline.log" work/i3907/$n.log
    done
    cmp work/i3907/range3 work/i3907/range4
    sha256sum work/i3907/range3 artifacts/node/115/hl-node
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: The sibling allowed-list-writes left the zero arm open.
With the field helper interpreted, the two fields take different paths.
In node115-fp-w4-1609100 (ELF VAs 0x1609100..0x1609301), the branch at
0x1609115 selects Range on a zero first word. At 0x16091e8 RCX points
directly to +8 and R8 selects table 0x64032e8. At 0x1609206 RCX points
to a stack reference to +12 and R8 selects 0x64031a8. Both calls use
0x64dfad0 -> 0x167d950. The +24 table entries select 0x1607c70
(direct u32) and 0x1608170 (loads a pointer first). The min/max naming
follows the contiguous literal at 0x46aa1b. Both conversions reach
0x167e9d0 via 0x64dfa00. The only hook is the terminal synthetic sink.

Runtime logs: [offline.log](offline.log) contains input mode, one-based
failure position (zero for success), min, max, then target and Rust status
and hex write sequences. It also includes source hashes, relocation
destinations, literal bytes, exact FDE bounds, body hashes, visited
instructions with bytes and three independent interpreter mutations.

## Implementation and comparison

Test results: Two identical optimized builds including the existing
src/bincode-fork/src/error.rs produced SHA-256
e6f35452c10ac11e2782a4a1d55bf7d1121173a089c4d227800143e2678158db.
Both matched 425/425 traces including 365 sink errors, 30 unimpeded runs
and 30 one-past-end controls. Compact and alternate decimal, lower and
upper hex cover zero, u32 maximum, reversed bounds and digit transitions.
No writes followed the rejected call. Switching either field offset or
shortening Range changed the trace. No masks.

## Results and limitations

Observed instruction addresses cover 106/106 and 107/107 in the two
numeric FDEs and 109/109 in the field helper. This measures visits only.
The outer FDE has 64/130 visited here. No full caller, width or precision
coverage, compiled identity, new window or gate claimed. Next connect the
integer type mismatch tag in the enclosing error formatter to both nested
integer formatters.
