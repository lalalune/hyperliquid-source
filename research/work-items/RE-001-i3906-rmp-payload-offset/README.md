# RE-001 #3906 — Result tag versus map storage sentinel

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Reader | Standalone payload | Wrapped cleanup | Shared dying_next |
|---|---|---|---|
| 0x1b7f160 | 0x187fd60 | 0x188f600 | 0x24465c0 |
| 0x49e2320 | 0x4854820 | 0x4863e10 | 0x51db960 |

Each reader passes rsp+160 twice to the registered standalone drop and
rsp+256, rsp+8, rsp+256 to the wrapped one. The former tests capacity
at +24. A zero outer tag in the latter moves that test to +32. In both,
negation overflow selects the owning tree loop. Otherwise nonzero
capacity scales by 16. The same registered iterator target is reached
through both paths for each reader.

Nonzero outer tag selects an error at +8. Signed tables at 0x4aed24
and 0x7f4b68 resolve to +35 (IO), +234 (return), +125 (bytes).
The three-word prefix and key identities are opaque. No standalone,
iterator or table credit.

Two 235-byte FDEs each match 218 raw bytes. All 430 bytes outside
ten fields match. Static replay checks every destination, the four
existing body digests and one mutation per byte. No node code runs.
With the pinned index, Capstone 5.0.7 and Rust 1.95.0 targeting
x86_64-unknown-linux-gnu, run from the repository root

    python3 research/work-items/RE-001-i3906-rmp-payload-offset/verify.py
    python3 -m unittest discover -s tests -p test_rmp_payload_offset_115.py
