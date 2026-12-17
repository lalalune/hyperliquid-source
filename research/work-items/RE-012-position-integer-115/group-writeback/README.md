# RE-012 #3921 Grouped position cache writeback

Info API, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4479d9a87b61ffd52ee1d56ce1506d3d4dda23e0. Independent MIT
src/node115-position-integer/group_cache.rs uses the existing
src/node115-base/src/l1_map.rs. No new packages or lock changes.

## Reproduce

From repository root, Linux x86-64. Tool versions and input hashes
in offline.log. Temporary rustc rlibs, edition 2024 for the base map
and 2021 for the projection and synthetic driver. Only the driver runs.

    p=research/work-items/RE-012-position-integer-115/group-writeback
    python3 "$p/check.py" | cmp - "$p/offline.log"
    rustfmt --edition 2021 --check src/node115-position-integer/group_cache.rs "$p/driver.rs"

## Evidence

ELF VAs, text file offset VA minus 4096. Focused objdump and readelf
records include complete entry, search and insertion FDEs. The two
early tests at 0x2c7fd94 and 0x2c7fe65 distinguish absent position
and zero contribution. On grouped tag zero the quotient saved at
0x2c7fe4d selects the entry at 0x2c80013 before the group bounds
test. At 0x24226d7 occupied entries skip the constructor. Otherwise
0x2422723 passes the state, copied twenty bytes, group and ECX=1.
0x2422750 and 0x242277a pass the resulting word to tree and ring
insertion respectively. 0x2422764 and 0x242279c recover a slot
at node +96+8*i or ring base +8+16*wrapped_index. The caller
dereferences it at 0x2c8002b.

At 0x2db67df a tree with fewer than 32 entries takes conversion
before search. At 0x2db6913 an occupied ring avoids promotion
even at 64 entries. Only a miss above 63 takes the tree path.
These observations justify the existing L1Map entry policy here.

## Implementation and comparison

Previously selection required one supplied word per position.
The cache now retains successful constructor results and only calls
the supplied computation on vacancies. The sorted Python dictionary
oracle uses the target reciprocal multiply and checks the final
ordered map, storage kind after every operation, miss trace and
all returns. Both builds agree on 756 sequences of seven attempts.
All six altered Rust builds diverge. Includes shifted rings, small
trees, threshold neighbors, high tag bytes and signed extrema.
An out-of-i64 fixture marks a local callback failure followed by
retry. This is a host control, without native error equivalence.

## Limits

Assume valid unique rows and successful allocation. Constructor
arithmetic, physical tree shape, diagnostic exits and pointer identity
remain open. No normalization, compiled placement or gate requested.
Next bind cache lifetime and address to the account collector.
