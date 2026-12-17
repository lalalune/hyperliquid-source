# RE-001 #3906 Foundation utilities — distinguish collector formatting tables

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base e29f408279025207ac4f2baa0a714cda99cd12a2. The previous
[JSON packet](../collector-json/README.md) followed the character slot.
Here one independently authored Rust fmt::Write probe reproduces the
string entry and explains the distinct write_fmt addresses of two tables.

## Evidence

Change types: non-ui

Proof of change: [offline.log](offline.log) records full FDE ranges and
instructions, static ELF VAs, object bytes, relocations and placed bytes.
The collector LEA at 0x4fcd8bc selects 0x649ffd0. Both this table and
0x649ff88 agree with the compiler's 48 file bytes including size 24 and
alignment 8. Both carry RELATIVE relocations for drop, write_str,
write_char and write_fmt at offsets 0, 24, 32 and 40. The first three
destinations coincide. The fourth returns to the corresponding table
via a PC32 reference before jumping through 0x64df6f0 to the registered
core formatter at 0x1680500. Swapping tables breaks each comparison.
The second table's application caller and original Rust types are unknown.

Proposed controller registrations, end exclusive

| Method | ELF VA range | Raw equal | Placed equal |
|---|---|---:|---:|
| write_str | 0x50b5fc0..0x50b5fd0 | 12/16 | 16/16 |
| core write_fmt, collector | 0x50ed1c0..0x50ed1d3 | 11/19 | 19/19 |
| core write_fmt, sibling | 0x50ed220..0x50ed233 | 11/19 | 19/19 |

The same compiler section is placed twice for write_fmt. Already tracked
write_char at 0x50ed0f0 yields 158/162 raw and 162/162 placed. Exclude
it from new credit. No masks. S - P - 4 applies to each recorded PC32,
GOTPCREL and PLT32 field. The two escape calls bind to the registered
serde_json helper at 0x50a3510. The local escape implementation supports
probe execution only. Its body is outside the comparison. The data check
compares the unrelocated table and checks slot roles and target addends,
without claiming an independently linked table or historical layout.

## Reproduce

Test results: From repository root on Linux x86-64 with Rust 1.95.0,
Python 3.12.3, Capstone 5.0.7 and GNU binutils 2.42

~~~sh
p=research/work-items/RE-008-node115-latency-ema-projection/collector-fmt
python3 -B "$p/check.py" | diff - "$p/offline.log"
rustfmt --edition 2021 --check "$p/probe.rs"
~~~

Runtime logs: [offline.log](offline.log) records two matching rustc -O
builds, a passing synthetic timestamp and UTF-8 test, six wrong destinations,
216 one-byte changes and two sibling substitutions rejected. Only the
probe runs. The dummy optional boxed byte yields a **26-byte** destructor
instead of the 14-byte FDE at 0x50efea0. Both inspect +16. The target
branches to 0x50f0580 for a nonzero word. An exploratory explicit take
also retained a clearing store and missed at 25 bytes. No drop, error
representation, full serializer identity or gate claim. Next resolve
0x50f0580 and its owned fields before attempting destructor placement.
