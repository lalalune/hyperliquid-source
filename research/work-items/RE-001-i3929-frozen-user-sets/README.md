# Which optional collection sits behind the frozen_users tail jumps?

RE-001 #3929, foundation / vendored-crates. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Field entry | Wrapper | Sequence collector | Address helper |
| --- | --- | --- | --- |
| 0x25a6bd0 | 0x293b130 | 0x254fa00 | 0x2630fd0 |
| 0x464c810 | 0x3d2b240 | 0x4614d00 | 0x3ee7590 |
| 0x50703e0 | 0x5aad100 | 0x5062510 | 0x4e1c140 |

Each wrapper loads frozen_users at +8, sets length 12 and tail-jumps
at +20. Each entry writes null for zero. Otherwise it advances eight
bytes and passes the payload in rsi, keeping the serializer in rdi.
The three 1,085-byte sequence collectors all set scratch length 42
at +556 and input length 20 at +561, then call their address helper
at +584. A 232-byte control at 0x46419d0 advances four and reverses
the argument roles. Five fixed bytes distinguish it.

The [probe](probe.rs) models a BTreeSet of 20-byte users using the
repository's [hex helper](../RE-008-i3928-staking-rmp-low/hex/src/lib.rs).
Only the three entry bodies receive credit. Set identity remains a
layout hypothesis. Other records keep the key writer shared.
Next check how the reader handles duplicate addresses.

Run python3 research/work-items/RE-001-i3929-frozen-user-sets/verify.py
from the root with Rust 1.95.0 for Linux x86-64. The offline build
uses ThinLTO and inline threshold 450. [Records](records.json)
show 618/696 raw, 612/612 fixed, 21 placements and 696 mutations.
No captured code runs.
