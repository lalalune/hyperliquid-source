# RE-015-node115-info-api-query-map • #3921

Static map of the future chain that answers each of the 55 `InfoRequest` arms in Linux x86-64 hl-node #115
(`artifacts/node/115/hl-node`, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
**No byte credit, no window registered, no progress gate requested.** It records where the reads that
`src/info-api/src/handler.rs` still stands in for (32 of 55 arms answer `{type, chain, height}`) live in the binary.

## Observations (`query-map.json`, re-derived from the pinned binary by `map.py --check`)

- Every one of the 48 boxed arms of the dispatcher (`RE-015-node115-info-api-dispatcher-map`) has the same shape:
  outer poll (vtable slot 3 of the boxed future) -> a second boxed future built inside it -> one locked wrapper
  (about 2.4 KB; it takes a read lock on the state, counts readers at state +0x6a8, and sends a timing sample)
  -> one timed closure of 1.5-3.5 KB -> in 22 arms, one function called with the state pointer loaded from +0xb00.
- 44 arms resolve to a wrapper and a timed closure by this rule. 22 of those reach a state-pointer reader.
  The other arms are not boxed (5, 13, 14, 23, 24, 30, 48), or build their future differently (arms 31, 32, 34, 38,
  whose boxed futures are 72 bytes and do not match the rule).
- Of the 32 placeholder arms, only `perpCategories` and `perpConciseAnnotations` (readers `0x2cf9fd0`, `0x2cfa1e0`)
  and `userRateLimit` (reader `0x2b91990`) reach a function that an existing window already owns. Four timed closures of
  placeholder arms are registered info-api windows (arms 33, 44, 45 and 47, `node115-info-profiled-read-*`); the other
  placeholder closures are not. The reconstruction of those 1.6-3.6 KB bodies is the open work, not the JSON text.
- `perpCategories` (reader `0x2cf9fd0`, 514 B) walks two vectors in the state: 512-byte rows at +0x4638 (count at +0x4640)
  and 0x510-byte rows at +0x1338 (count at +0x1340), calls `0x4524e40` (argument 5 and a record at `0x648b978`) when the counts differ,
  collects 48-byte items and passes them to one routine below 21 items and another from 21 up (`0x26d25e0`, `0x4f3b300`;
  presumably a sort). The row layouts are not read here.
- `userRateLimit`'s closure (`0x2a3bf20`) does floating-point volume arithmetic and a rate-limiter update
  (`0x4771f70`) under the lock; its JSON writer is `0x2ed62e0` with fields `cumVlm`, `nRequestsUsed`, `nRequestsCap`,
  `nRequestsSurplus` (checked against the rodata strings). The values are not a lookup.

## The 32 placeholder arms

| arm | request | outer poll | timed closure (size, registered owner) | state-pointer reader (size, owner) |
|---|---|---|---|---|
| 5 | `outcomeMeta` | not boxed | none found | none found |
| 6 | `outcomeDeployerLimits` | 0x2981220 | `0x2a3f6f0` (3117 B, unregistered) | none found |
| 12 | `activeAssetData` | 0x29819f0 | `0x2a44f40` (2574 B, unregistered) | none found |
| 15 | `userVaultEquities` | 0x297eff0 | `0x2a49ce0` (2175 B, unregistered) | none found |
| 18 | `subAccounts` | 0x29800f0 | `0x2a4b590` (2356 B, unregistered) | `0x297acc0` (455 B, unregistered) |
| 19 | `subAccounts2` | 0x297d860 | `0x2a35de0` (2240 B, unregistered) | `0x4716880` (205 B, foundation) |
| 20 | `userFees` | 0x2980e20 | `0x2a41e60` (1791 B, unregistered) | `0x297b000` (1880 B, unregistered) |
| 21 | `userRateLimit` | 0x297d690 | `0x2a3bf20` (1752 B, unregistered) | `0x2b91990` (1042 B, fees) |
| 22 | `spotDeployState` | 0x297fed0 | `0x2a5b8c0` (2588 B, unregistered) | none found |
| 23 | `spotPairDeployAuctionStatus` | not boxed | none found | none found |
| 24 | `perpDeployAuctionStatus` | not boxed | none found | none found |
| 25 | `votes` | 0x29824f0 | `0x2a3b6a0` (2162 B, unregistered) | none found |
| 26 | `delegations` | 0x2981650 | `0x2a37dc0` (1663 B, unregistered) | `0x2b7c2b0` (507 B, unregistered) |
| 29 | `userToMultiSigSigners` | 0x297d240 | `0x2a4d0e0` (2871 B, unregistered) | none found |
| 32 | `perpDexLimits` | 0x2968810 | none found | none found |
| 33 | `validatorL1Votes` | 0x2980530 | `0x2a59830` (1629 B, info-api) | `0x2666fe0` (341 B, unregistered) |
| 34 | `marginTable` | 0x2968470 | none found | none found |
| 38 | `perpDexStatus` | 0x2968b40 | none found | none found |
| 39 | `borrowLendUserState` | 0x2980a60 | `0x2a47db0` (1947 B, unregistered) | none found |
| 40 | `borrowLendReserveState` | 0x297cc60 | `0x2a40cc0` (2739 B, unregistered) | none found |
| 41 | `allBorrowLendReserveStates` | 0x297fb50 | `0x2a3c600` (2215 B, unregistered) | none found |
| 43 | `perpAnnotation` | 0x297d420 | `0x2a48550` (2340 B, unregistered) | `0x297bfa0` (1160 B, unregistered) |
| 44 | `perpCategories` | 0x2980380 | `0x2a3f080` (1639 B, info-api) | `0x2cf9fd0` (514 B, dex-registry) |
| 45 | `perpConciseAnnotations` | 0x29806e0 | `0x2a46780` (1639 B, info-api) | `0x2cfa1e0` (514 B, dex-registry) |
| 46 | `tokenAnnotation` | 0x2981000 | `0x2a40320` (2464 B, unregistered) | none found |
| 47 | `tokenConciseAnnotations` | 0x297dc60 | `0x2a5b250` (1639 B, info-api) | `0x2cfa3f0` (564 B, unregistered) |
| 48 | `settledOutcome` | not boxed | none found | none found |
| 49 | `settledQuestion` | 0x2983570 | `0x2a3a2c0` (3238 B, unregistered) | none found |
| 51 | `gossipPriorityAuctionStatus` | 0x2980c60 | `0x2a57250` (3554 B, unregistered) | none found |
| 52 | `outcomeTemplates` | 0x297f710 | `0x2a588d0` (2178 B, unregistered) | none found |
| 53 | `aqav2InterestHistory` | 0x2981490 | `0x2a37270` (2891 B, unregistered) | none found |
| 54 | `userStarState` | 0x2980890 | `0x2a53be0` (1835 B, unregistered) | none found |

`unregistered` means that no window of `research/byte-windows.json` starts at or covers the address.

## Inferred or unresolved

- The chain rule is a heuristic over direct calls and vtable address loads; it is validated only by the record check,
  not by emulation. Arms that match no rule are listed as such rather than guessed.
- What each closure computes, the row layouts it reads and the error text it returns are not established here.

## Replay

From the repository root (Python 3.12, Capstone 5.0.7):

    python3 -B research/work-items/RE-015-node115-info-api-query-map/map.py --check
    python3 -B research/work-items/RE-015-node115-info-api-query-map/map.py --self-test
    python3 -m unittest tests.test_info_api_query_map_115 -v

`--self-test` requires ten corrupted copies of the record to be rejected (digests, swapped names, dropped arm,
moved wrapper, changed size, moved or dropped reader, changed owner, wrong boxed flag).
