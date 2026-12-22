# Perp size and notional formatters

RE-004 #3908, assets. Linux x86-64 hl-node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Start | Witness | Integer function | RELATIVE method slots |
| --- | --- | --- | --- |
| 0x46dcc40 | &Ntli | 0x1689590 | 0x6484800, 0x648ce40 |
| 0x46dcd10 | &Ntl | 0x1689420 | 0x648c6f8 |
| 0x42167b0 | Szi | 0x1689590 | 0x648ce60 |

Extend the [market probe](../RE-001-node115-market-quantity-debug/)
and the [vault table evidence](../RE-010-i3925-vaults-debug-tables/).
The latter used the signed reference as a peer for the unsigned one.
Here compile both plus the direct signed size, enumerate the four
method slots after 0/8/8 headers and test the integer type in each
object relocation. Neither signed method nor the previously compared
unsigned peer had a registry window on the reviewed base.

All three write a name, number, comma, market and closing parenthesis.
Two different slice records point to Perp. The reference forms have
199 bytes and disagree at fixed byte 30 when exchanged. Using the
direct Ntli control at 0x46a69d0 instead of Szi fails at byte 27.
The name lengths and signed integer slots independently constrain
the assignment. No arithmetic or business behavior is established.

Run `python3 research/work-items/RE-004-i3908-perp-quantity-fmt/verify.py`
from the indexed root with Capstone and rustc 1.95.0 for Linux x86-64.
This uses a standalone ThinLTO build with 16 units and no-op linker.
No executable runs. The archive holds unlinked sections. Replay checks
491/594 raw bytes, 486/486 fixed bytes, 27 fields and 594 mutations.
