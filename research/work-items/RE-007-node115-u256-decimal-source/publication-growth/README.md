# RE-004 #3908 assets | Publication growth through the 40-byte allocator

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision a9f0a1406c44ab9fb3bc7633c6a1f29238dce8fd. Non-UI.
Static target only. Independent MIT test of the existing
src/node115-u256-decimal-scale/src/lib.rs. No Cargo or dependency changes.

## Proof of change

[Publication search](../publication-search/README.md) left the indirect
grow call unresolved beyond its slot. Follow the actual object relocations
from Publications::publish through insert_mut, grow, grow_one and
finish_grow. This distinguishes the other specialization with a 16-byte
element in the same library. Both insert FDEs (24bba70 and 57ee350)
call via 64e5d18 at +29. ELF VAs in hex, text file offset VA minus 1000 hex.

| Complete readelf FDE | Raw | Placed | Targets |
| --- | --- | --- | --- |
| 57fdd80..57fde1b | 146/155 | 155/155 | 64e6950 → 43bbc60, memmove and memcpy |
| 43bbc60..43bbcc4 | 94/100 | 100/100 | 43bd550, 64df498 → 141e264 |

No masks. Place GOTPCREL to the slot and PLT32 to the function using
destination minus four minus field VA. All five wrong destinations
(+8 individually) and 255 individual low-bit changes rejected.
[Offline log](offline.log) includes exact bytes, chain, toolchain and tests.

For full rings of n elements, grow_one selects max(4,2n), alignment 8
and size 40 (+d through +32). Grow skips movement for head zero (+22).
Otherwise +30..+4b selects memmove to new capacity minus first length
when first length <= second length or added space is insufficient.
The latter cannot occur for the capacities tested. Otherwise memcpy
moves the second part after the old allocation's used range within the
expanded buffer. Insertion then decrements head if the prefix is no
longer than the suffix. The test compares both physical slices and every
field to ordered vector insertion with this split prediction.

## Reproduce and limits

From repo root, Linux x86-64, Python 3.12, pyelftools 0.33, GNU readelf
2.42, rustc 1.95.0 edition 2024 -O overflow checks on, 16 codegen units.
Only synthetic Rust executes. Two builds reproduce the selected sections
and relocations. Each passed all 87,361 full layouts for capacities 0..63,
every head and insertion position including 1,023 growth ties. At 64 a
miss promotes to tree and is excluded. Five offline crate tests passed.

~~~sh
set -eo pipefail
p=research/work-items/RE-007-node115-u256-decimal-source/publication-growth
python3 "$p/replay.py" | diff -u "$p/offline.log" -
cargo test --offline --manifest-path src/node115-u256-decimal-scale/Cargo.toml
~~~

The prior probe insert measured 293 bytes. This rlib emits 227 vs 261,
and finish_grow measures 175 vs 233. No credit for unequal extents.
The placement establishes call destinations, leaving allocator/error
implementation, loader behavior and whole caller identity open.
Existing rust-alloc registrations cover both helpers. No new registry
entry or gate. Next compare cross-crate ThinLTO for insertion and allocation.
