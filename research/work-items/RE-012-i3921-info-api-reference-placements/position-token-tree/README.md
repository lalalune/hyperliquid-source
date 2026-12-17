# RE-012 #3921 Info API tag-two tree lookup through three user indexes

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 14c0a4d2c53a20b7fd900ea868b8d4cdf0d72eaf. Independent Rust in src/info-api/src/position/cache.rs. Unchanged locks and dependencies.

## Evidence

Change types: non-ui
Proof of change: [prior stop](before.log) on key 2 becomes product 2000000, balance 666666, margin 500000 and price bits 4622372152117213237.
Runtime logs: [offline projection and disassembly](offline.log), [Cargo, Clippy and regression](tests.log).

One complete FDE 0x2a88650..0x2a88a1b, ELF VAs, text file offsets VA minus 4096. See position-token-ring for caller and indexed token map. Tree marker is bit 63 alone. 0x2a88793 reads root +8, null gives zero. Height +16 decrements on descent only. 0x2a887a9 reads u16 count +362. RDX begins at -1 so first key is +8. Each unsigned comparison advances RDX and subtracts 24 from RDI, including on equality. Hence 0x2a888c5 selects +72 minus RDI, or +96 plus 24 times the zero-based slot. Both internal and leaf values feed the existing unsigned difference, division by 100 and cap. On a miss 0x2a8880d takes child +368 plus eight times insertion index unless height underflows. Header length is unused. Eleven slots inferred from key and value spacing. Count above eleven, excessive height, null children and short snapshots use local protective stops.

Test results: 652/652 at each optimization level. Independent dictionary over 287 keys covers both sides of the signed boundary, every separator and all 24 full leaves. 288 absent neighbors, 13 boundary and corruption cases, 64 additional projections combining indexed state, indexed token tree and indexed group account with varying limits. Retained range bit flip and verified both displacements. Ring regression outputs identical. No execution of captured code, byte comparison to compiled Rust, masks, gate or registration requested.

## Reproduce

From repository root at this increment with work/ present. Driver is the adjacent ring check.rs. Tool versions and source hashes in offline.log. The historical ring log includes a blank line after the data dump and earlier source hashes. Compare its final two output digests across increments.

```sh
d=research/work-items/RE-012-i3921-info-api-reference-placements
p=$d/position-token-tree
bash "$p/before.sh" | diff - "$p/before.log"
python3 -B "$p/replay.py" | diff - "$p/offline.log"
bash "$d/position-accounts/tests.sh" position-token-ring/replay
make verify catalogue-check
```

Assume immutable valid sorted trees, initialized defaults and successful cache insertion. No side effects modeled. Matching zero tokens still stop before 0x2a88725. Next trace the resolved group-zero helper and its mode-four adjustment. Aggregate and cache mutation remain open.
