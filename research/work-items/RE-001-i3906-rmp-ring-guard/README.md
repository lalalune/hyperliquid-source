# RE-001 #3906 — Saved capacity across MessagePack deque cleanup

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The six 177-byte functions all receive rsp+40, rsp and rsp from their
respective reader. The last two calls follow the first by 49 and 62
bytes. The caller shape alone cannot distinguish the element drops.

| FDE | Stride | Deque child | Alternate tree |
|---|---|---|---|
| 0x30105d0 | 208 | 0x4590b50 | 0x3937ca0 |
| 0x301b6c0 / 0x301b780 | 208 | 0x458b600 | 0x3931890 |
| 0x301b950 / 0x301ba10 | 224 | 0x458bc60 | 0x39337c0 |
| 0x3023460 | 304 | 0x45909b0 | 0x3933320 |

The outer error is at +8. Otherwise capacity at +8 selects the
tree on negation overflow. For the deque R15 saves capacity before
the protected call at +102. Its LSDA sends an exception to +142.
Both exits read the allocation at +16, scale saved capacity by the
same stride and skip zero capacity. The Rust guard retains the outer
base and saved capacity. The external drain models element destruction
only. WORDS is stride divided by eight minus one. Row types are opaque.

Static replay checks all existing child digests, 18 caller sites,
42 table entries and one mutation per byte. The six FDEs match 911/1062
raw and 894/894 outside 42 fields. No table or child credit. No node
code runs. With the pinned index, Capstone 5.0.7 and Rust 1.95.0
x86_64-unknown-linux-gnu, run from the root

    python3 research/work-items/RE-001-i3906-rmp-ring-guard/verify.py
    python3 -m unittest discover -s tests -p test_rmp_ring_guard_115.py
