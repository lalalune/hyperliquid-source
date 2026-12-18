# Interest history cleanup on unwind

RE-015 / info-api / rust-core, #3921. All addresses are ELF virtual addresses in Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [query map](../RE-015-node115-info-api-query-map/README.md) links query 53 (aqav2InterestHistory) to 0x2a37270. Its LSDA at 0x251c48 contains the row e7 09 0b 96 15 00. Decoding the unsigned fields gives a protected range [1255,1266), landing offset 2710 and action zero. The call at 0x2a3775c falls inside. At 0x2a37d06 the cleanup saves RAX and passes RSP+112 to 0x29eb680 via the call at 0x2a37d0e.

## Two interpretations of the same field

Let H be 2^63. Negating the word at +16 overflows only for H. JO then selects wrapper offset 53 and passes the address of field +24 to 0x246f720. Zero and H+1 return at offset 52. Otherwise the wrapper loads a pointer from +24 and scales the word by eight then five. The resulting 40-byte stride and zero flags reach slot 0x64df4a0, relocated to 0x635de30.

The Rust probe uses a union and a pair of a four-byte key and a 32-byte value. This layout also predicts the 408 and 504 byte node sizes in the [registered tree](../RE-002-node115-hashbrown-residual-containers-link/README.md). The probe's own tree still differs at 18 non-field bytes starting at +67. Only the wrapper receives credit. A next experiment should vary key alignment and compare the tree's first differing block before inferring a key type.

Cold hints on the three exceptional cases reproduce the observed branch order. Removing them changes JO at +10 from 70 29 to 70 15. Neither source types nor branch frequencies follow uniquely from the match.

## Replay

From the reference checkout with Rust 1.95.0 and Capstone 5.0.7 run

    python3 research/work-items/RE-015-i3921-interest-map-unwind/verify.py
    PYTHONPATH=tests python3 -m unittest test_interest_map_unwind_115

Compare stdout to offline.log. The complete 62-byte wrapper matches 54 bytes raw and all 54 outside the four-byte GOTPCREL and PLT32 fields at +48 and +58. Both addends are -4. The replay checks destinations separately and exercises mutations. No captured code runs.
