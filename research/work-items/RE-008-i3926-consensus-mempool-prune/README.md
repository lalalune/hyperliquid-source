# RE-008 node #115: consensus mempool prune check (0x28abdd0)

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component consensus, issue 3926. Partial packet: one window, changes no gate. Nothing from the node is executed.
Crate: `src/node115-consensus-mempool-prune`, built from the L1Map model of `src/node115-dex-registry-l1map-keys` (RE-007): the same l1map.rs, workspace and profile (rustc 1.95.0, ThinLTO, 4 codegen units, vendored dependencies); only the module with the compared function is new.

## Result (offline.log)

`0x28abdd0..0x28abee2`, 274 bytes, complete FDE: every byte outside the 2 relocation fields is equal (266 raw-equal bytes, 0 non-relocation differences). The relocation fields (the collect call and the sdallocx import) are masked, not linked.

## Observed

- The argument holds an L1Map at +0x18 (VecDeque form: capacity +0x18 with the 0x8000000000000000 niche for the BTreeMap form, pointer +0x20, head +0x28; both forms keep the length at +0x30).
- It returns at once unless the length times two overflows or exceeds 2200: `test rax,rax; setns` plus `lea rdx,[rax+rax]; cmp rdx,0x899`.
- Otherwise it builds the 0x48-byte L1Map row iterator (rows 96 bytes; VecDeque slices or BTreeMap range) followed by one word 10, and calls 0x234ab40 (834 bytes, not registered). 0x234ab40 returns an empty Vec when that word is 0 and decrements it before each row, so the word is a Take count, and it collects 8-byte elements.
- The returned Vec<u64> is freed (sdallocx, capacity * 8) and nothing else is done with it.
- One direct caller: 0x2e0ffd7 in 0x2e098e0 (a 30816-byte consensus function); the string node/src/consensus/mempool.rs is at 0x44f69a.

## Inferred

Source shape: `if len.checked_mul(2).is_none_or(|d| d > 2200) { let _first: Vec<u64> = map.iter().map(|(k, _)| *k).take(10).collect(); }`. Whether the Map comes before or after the Take is not visible here (same layout). The dropped Vec suggests a use compiled out of this build (for example a log line); not established. The value type and the owner structure are stand-ins.
Trial builds outside this packet (not logged): `len > 1100`, `saturating_mul` and `unwrap_or(usize::MAX)` fold to a single compare and a shorter body; `map_or(true, ...)` gives the same length with two instructions in a different order.

## Reproduce

    python3 research/work-items/RE-008-i3926-consensus-mempool-prune/verify.py            # committed bodies against the target
    python3 research/work-items/RE-008-i3926-consensus-mempool-prune/verify.py --rebuild  # compile again, require identical bodies
    python3 -m unittest tests.test_consensus_mempool_prune_115
