# Does the second map keep its release target across both exits?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Entry | Calls checked | First tree step | Second tree tail | Unwind item |
| --- | --- | --- | --- | --- |
| 0x24ae690 | 6 | 0x244be40 | 0x24726c0 | 0x24aa710 |
| 0x277b250 | 7 | 0x244be40 | 0x24726c0 | 0x2775780 |
| 0x57dbb30 | 6 | 0x51e48d0 | 0x5247710 | 0x57d70d0 |
| 0x5b165d0 | 16 | 0x51e48d0 | 0x5247710 | 0x5b0ad00 |

The map at +32 uses a 32-byte ring stride or drains the tree at
instruction offset 150. The map at +64 multiplies capacity by 20
with a shift by two and fivefold LEA. Its tree jumps to the second
tail. If the first traversal unwinds, the item cleanup at +257
repeats the second stride at +26 and +30 and reaches the same
tree tail at +15. Doubling that stride fails at byte 215.

The [probe](probe.rs) models this as PairC. Pinning three other
shapes keeps cleanup paths shared. The isolated build gave 260
bytes. The tree step, tail and sized free are external interfaces
in this compile-only probe. Only the four enclosing drops receive
credit. The prefix remains opaque. Next resolve its fields at the
construction sites.

Run python3 research/work-items/RE-001-i3929-paired-map-exits/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 225 and loop rotation header limit two.
[Records](records.json) show 1000/1104 raw, 992/992 fixed, 28 placements
and 1104 mutations. No captured code runs.
