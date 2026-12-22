# Which state selects each input to the common helper?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Seven incoming calls reach 0x5a40910. With outer state
three, a zero at +4576 selects +232. Three followed by
zero at +4570 selects +1672. Both reach the same add
and call to 0x5a5ae00. Two nested threes instead call
0x5a41860 on +3072 and clear +4569 on both exits.

The outer zero arm calls on +152 then on the base.
Both active outer arms end at +184. A normal tail jump
and two landing calls target 0x5a51a80. The model
represents the helpers as opaque calls. Check their
field reads before inferring shared source types.

Run python3 research/work-items/RE-001-i3929-two-offset-join/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 200/225 raw, 185/185 fixed, 10 placements
and 225 mutations. No captured code runs.
