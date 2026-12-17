# RE-004 #3908 quantity aggregate alert locations

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static replay at 0890f3c4e7152aa6b02e5fcd09ae2ccb5cf95470.

## Why replay failed

The first-party packet originally compared one 490-byte compiler body with two complete FDEs.
RE-004-node115-rule-h-retire later removed node115-re004-qtyagg-assets-5afb3b0.
RE-001-node115-exact-copy-registration subsequently registered node115-xcopy-5afb3b0.
The old overlap check treats the successor as an unrelated owner. Staging both IDs double counts
0x5afb3b0..0x5afb59a. The original packet README and the retirement verdict remain pinned history.

## Which data the compiler bodies name

Each FDE has six RIP-relative location references and one shared GOT load.
0x22f0280 loads 0x642d228 and 0x642d3e0. 0x5afb3b0 loads 0x64bc7e8 and 0x64bc890.
Resolving the relative relocations gives the same file pointer 0x435910, length 18,
l1/src/qtys/mod.rs lines 831 and 833, column 1. At +0xf8 and +0x161 the two overflow
paths move r8 and r10 respectively into rsi. At +0x10c and +0x173 both call through r9
from the GOT slot 0x64e4ea8. Its target 0x4524e40 reads the first 16 bytes and the
four-byte line at +16, at 0x4524e7e and 0x4524e81.

The retirement comparison read eight words per reference. Its word 3 difference at
+24 belongs to the next location. Separate LEAs at 0x22e4c65 and 0x5afeec7 name
0x642d3f8 (oracle.rs) and 0x64bc8a8 (bridge2.rs). Neither of those addresses is a
referent of the two aggregate FDEs. Redirecting +153 to the adjacent record still
passes a relocation-qualified comparison and fails the new field check.

## Replay

From the repository root run these commands with the pinned artifact and offline Rust dependencies.

    python3 -B research/work-items/RE-004-node115-qty-aggregate-ratio/census.py --verify --rebuild
    python3 -B research/work-items/RE-004-node115-qty-aggregate-ratio/alert-locations/check.py
    python3 -B -m unittest discover -s tests -v -p test_assets_qty_aggregate_ratio_115.py

The original seven compiler fields, both target hashes and all unmasked bytes are checked.
The registry must hold the original at 0x22f0280 and exactly one pinned successor at
0x5afb3b0. The historical staging fixture is isolated from live coverage. The original
931/980 raw bytes remain 462/490 and 469/490. The helper is a stand-in in the Rust harness.
No runtime, whole-node equivalence or new coverage is claimed.
