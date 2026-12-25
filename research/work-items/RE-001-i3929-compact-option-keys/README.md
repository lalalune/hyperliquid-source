# Which byte distinguishes the compact optional field writers?

RE-001 #3929, foundation / vendored-crates. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Key | Tail wrapper | Entry | Offset | Present value call |
| --- | --- | --- | --- | --- |
| trigger | 0x2ed8f80 | 0x2ec33e0 | 8 | 0x2ed89f0 |
| trigger | 0x5209b90 | 0x508a990 | 8 | 0x51832d0 |
| debugDetails | 0x2f19990 | 0x2ebafd0 | 12 | 0x2f18e80 |
| liquidation | 0x5209a80 | 0x5081bd0 | 29 | 0x514c7b0 |

Each wrapper loads its key at +8 and length at +15 before jumping
at +20. Each entry compares one byte with 2 to select null or the
value delegate at +222. At zero-based byte 168 the displacement
separates three layouts. Both alternative compiler layouts fail at
exactly this byte for each entry. The two trigger copies share a
compiler body and require separate call and data placements.

The [probe](probe.rs) uses bool niches to model those offsets.
Additional integer and string operations exercise shared serializer
helpers. The field types and names inside the payload are hypotheses.
Only the four outer entries receive coverage. Next compare the
present-value delegates to determine their nested field order.

Run python3 research/work-items/RE-001-i3929-compact-option-keys/verify.py
from the root with Rust 1.95.0 for Linux x86-64. The offline build
uses ThinLTO and inline threshold 110. [Records](records.json)
show 1770/1900 raw, 1740/1740 fixed, 40 placements and 1900 mutations.
No captured code runs.
