# BookUserState rejects a single unsigned byte

RE-008 #3915, orderbook. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The six 471-byte callers pass control at +307 to these U8Deserializer
specializations. The formatters reached through slot +24 in the six
tables each load a 21-byte description, “struct UserStateSerde”.
Within each pair only the first operand changes destination. The table
address distinguishes the twins even where the method is identical.

| Reader | Parent | Table | Expected formatter |
| --- | --- | --- | --- |
| 0x23fae40 | 0x1817a50 | 0x642e6b8 | 0x2420530 |
| 0x23faee0 | 0x181e8a0 | 0x642e598 | 0x2420530 |
| 0x38d0400 | 0x2fa3ca0 | 0x646b4f0 | 0x38db6e0 |
| 0x38d04a0 | 0x2fa48f0 | 0x646cb30 | 0x38db6e0 |
| 0x5918360 | 0x47f2f40 | 0x64b4cf0 | 0x5942010 |
| 0x59182c0 | 0x47fb780 | 0x64b3bb0 | 0x5942010 |

The [record reconstruction](../RE-008-alt-book-user-state-decoders/)
supports the b/r/U/u layout with a set, a deque, an optional map and
a map. This probe uses word payloads. On the byte path the visitor
formats an unexpected integer and returns an error before conversion.
No successful record decoding or matching behavior is claimed. Keeping
the MessagePack custom error constructor addressable reproduces the
five operands. The equal-length MarginTable control at 0x274f200 fails
at offsets 4 and 150, in the stack allocation and restoration.

From the indexed repository root with Capstone and the Linux x86-64
target for Rust 1.95.0, run
`python3 research/work-items/RE-008-i3915-book-state-u8/verify.py`.
The locked offline build uses 16 codegen units, ThinLTO and a no-op
linker. Neither the probe nor node is executed. The six complete FDEs
match 824/936 bytes raw and 816/816 outside relocations. Replay checks
30 sites and 936 mutations. Helpers receive no additional credit.
