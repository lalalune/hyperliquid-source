# RE-012 #3927 — GossipConfigInner result cleanup

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [alternate decoder analysis](../RE-008-alt-state-type-decoders/README.md)
pairs 0x48d0280 with [0x5261d90](../RE-012-node115-gossip-config-decoder/README.md).
Their cleanup functions agree on the success layout even though the
parent bodies have unresolved inlining differences.

| Reader | Result cleanup | Stack offsets | Raw |
|---|---|---|---|
| JSON 0x5261d90 | 0x525b870 | 136 twice, 240 twice | 99/121 |
| MessagePack 0x48d0280 | 0x48525e0 | 168 three times, 240 once | 89/107 |

Outside tag 2 both release a vector at +16 with four-byte stride,
then tail-call 0x5249e80 on +40. The readers call that target directly
six and five times respectively. The semantic element type is open.

JSON tag 2 releases a 40-byte box at +8 through 0x525c020. The LSDA
at 0x39c324 selects +94 to release the box on unwind. MessagePack tag
2 dispatches the byte at +8 via 0x7f3080. Compiler table relocations
resolve to +31 for 0/1 (transfer to 0x48722a0), +106 for 2/3/4
(return), +85 for 5/6 (release nonempty bytes). Above 6 also returns.
The table and callees receive no coverage. Variant names are placeholders.

Static replay checks 188/228 raw and 184/184 outside eleven fields,
all seven signed table entries, direct calls and one mutation per
byte. No node code runs. With the pinned index, Capstone 5.0.7 and
Rust 1.95.0 targeting x86_64-unknown-linux-gnu, run from the root

    python3 research/work-items/RE-012-i3927-gossip-config-result/verify.py
    python3 -m unittest discover -s tests -p test_gossip_config_result_115.py
