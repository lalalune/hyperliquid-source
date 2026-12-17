# RE-011-i3918-evm-destination-call-write-serializers-115

Clean-room `#![forbid(unsafe_code)]`, zero-external-dep `rustc 1.95.0` reconstruction of **2 previously uncovered first-party `evm` (`#3918`) `DestinationCall` MessagePack (`rmp_serde` Write) serializer FDEs** across both CGUs in Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

- **`0x22f2a20..0x22f2c15` (`501 B`, CGU0):** `0` non-reloc diffs, `14/16` zero-peeking relocs placed -> **`493 / 501 B` (`98.40%`) raw-equal**.
- **`0x44dad80..0x44daf75` (`501 B`, CGU1):** `0` non-reloc diffs, `11/16` zero-peeking relocs placed -> **`481 / 501 B` (`96.01%`) raw-equal**.
- **Combined:** `2/2` FDEs (`+1,002 B`), `0` non-reloc diffs, `25/32` zero-peeking relocs placed (`977 / 1,002 B = 97.50%` raw-equal), zero overlap across sharded `research/byte-windows/*.json`.
