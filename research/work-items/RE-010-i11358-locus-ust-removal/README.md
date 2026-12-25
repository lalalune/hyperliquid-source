# RE-010 #11358: does node #115 ever remove a row from Locus `ust`?

- Component ID: action admission and multiSig (`src/hl-node/src/block_actions.rs`),
  issue #11358, follow-up of [RE-010-i11358-locus-ust-writers](../RE-010-i11358-locus-ust-writers/README.md).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: **no removal found**. This is a negative search result with the
  limits listed below, not a proof that rows are never removed.
- Scope: code that lowers the length of the map's entry vector or erases from
  its index table, and which action handlers reach a function that makes rows.

Static only: the ELF is read and decoded; nothing was executed.

## Question

A `multiSig` is refused with `0x12c` when its outer signer has no row in Locus
`ust`. hl-node keeps rows that admission makes. If #115 removed rows, a row here
would not show that #115 still has it.

## Method

`ust` is an `IndexMap` at Locus `+0x968` (`+0x14d8` where the base is 0xb70
lower): entries `{cap, ptr, len}`, the index table at `+0x18`, the hasher keys at
`+0x38`, entries of 0x60 bytes. Removing a row has to lower the length word
(`+0x978`, `+0x14e8`). [`follow.py`](follow.py) finds every aligned `lea` or
`add` that forms the address of the map or of one of its parts at these
displacements, for any base register, and follows the address forward through
registers, stack, direct calls and calls through relocated slots.

## Observed in the target

1. There are 421 such sites in 247 functions ([`sites.tsv`](sites.tsv)). 384
   were followed to the end.
2. 19 instructions wrote the length word of a followed map (`LENGTH_WRITES` in
   [`check.py`](check.py)). On maps with 0x60-byte entries these are the two
   inserters `0x26f6bd0` and `0x4ef54c0`, which store the length plus one
   (`0x26f6d87`, `0x4ef560c`). The others are inserters of other maps, B-tree
   inserts, and stores in futures. So no length of a map with 0x60-byte entries
   is lowered on the paths followed.
3. 14 instructions store 8 bytes or more over the length word directly
   (`DIRECT`). One is the constructor `0x2fc21d0` that the state-file reader
   `0x332c430` calls. The other 13 are in eight functions whose base is another
   structure, because they also store a state byte or zero inside what would be
   the vector.
4. `0x3be8660` (from `0x2bdf8f0`, `0x54a9c70` and `0x54b66b0`) gets `ust` as its
   third argument and only looks keys up in it (`0x4717440`, `0x3ed26e0`). What it
   shrinks belongs to its first argument, the structure of the nonce rings at
   Locus `+0x3af0`: expired agents leave the map at `+0x90` (`0x3ed4360`), and
   those without a `ust` row also the one at `+0xd8` (`0x4715f30`). hl-node does
   the same with its rings (`begin_block`).
5. `0x434daa0` (from `0x2a1dd50`, `0x4fb8990`, `0x4fb7b60`) gets a structure of
   pointers, one of them to `ust`. No write to the map was found below it.
6. The 62 places that were still unclassified, in 53 functions, are in
   [`functions.tsv`](functions.tsv): 14 functions drop a whole Locus, 6 work on
   another structure, and the rest read, or insert (`0x2bfb080`, `0x54e21b0`).
7. [`reach.tsv`](reach.tsv): for each of the 92 handlers behind the switch
   `0x55f99b0`, the writers of `writers.tsv` that it reaches through direct
   calls and relocated slots. 47 handlers reach none.

## What the search cannot exclude

- 37 sites in 27 functions reached the limit of 40,000,000 steps, so part of what
  follows them was not seen: `0x15c5390`, `0x1737fc0`, `0x269a1b0`, `0x2a07040`,
  `0x2a098b0`, `0x2b0cc50`, `0x2bdf8f0`, `0x2bf2ed0`, `0x2c71250`, `0x4e34320`,
  `0x4e34ce0`, `0x4fe9d90`, `0x4fea170`, `0x534acf0`, `0x534aef0`, `0x534b280`,
  `0x5486720`, `0x54a9c70`, `0x54b66b0`, `0x54e03e0`, `0x5601e50`, `0x5605ee0`,
  `0x560dd90`, `0x58c0f80`, `0x5901dd0`, `0x5909b30`, `0x5a5e290`. Rows with
  `finished` = `no` in `sites.tsv`. Between 2,500,000 and 40,000,000 steps these
  sites showed no further write to the map.
- 99 calls through registers or memory receive an address in the map, and 1535 get
  one inside a structure or behind a pointer of the map. They were not followed.
- 71 instructions store such an address outside the stack. Later uses of these
  copies are not seen.
- A function that is on the call stack twice, or more than 25 calls deep, is
  not entered again. Landing pads are not entered at all.
- A Locus reached through a base that differs from both known ones, or a map
  address formed in another way than `lea`/`add` with these displacements.
- Replacing a whole Locus, as reading a state file does.

## Inferred

- That a base is Locus follows from the use of the map as `ust` (hash, lookup,
  0x60-byte entries, the field name `ust`) or from other fields of Locus used in
  the same function. `functions.tsv` gives the basis of each.
- hl-node treats a row as permanent. A `multiSig` runs on that inference.
- hl-node treats a missing row as missing in #115 only while its rows come from a
  state file and nothing ran since that may make a row in #115 alone: the
  begin-block work (`0x5483850` reaches `0x5863ab0`, `0x54df920`, `0x5919660`,
  `0x54e3f00` and others), or a handler that reaches a writer in `reach.tsv`.
  Otherwise it refuses the block.

## Writers that hl-node does not model

All 55 writers of `writers.tsv` except the admission pair
`0x54848e0`/`0x54851a0`. Of the actions that hl-node executes, `order`, `modify`,
`batchModify`, `usdSend`, `spotSend`, `usdClassTransfer`, `withdraw3`, `cDeposit`,
`claimRewards`, `createSubAccount`, `subAccountTransfer`, `subAccountSpotTransfer`,
`updateLeverage`, `updateIsolatedMargin`, `createVault`, `vaultDistribute`,
`vaultTransfer`, `VoteEthDepositAction`, `l1ValidatorVoteBridgeDeposit` and
`VoteGlobalAction` reach one or more of them. The charge of `0x55f4d60` (four more
times the weight and `0xd0`, when `0x3becda0` says so) goes to a row that admission
has already made.

## Evidence

- Change types: non-ui
- Proof of change: `check.py` authenticates the target, derives the sites and
  the direct stores again, follows the 184 sites that take at most 3,000
  steps again, checks the bytes of the 19 stores, and derives `reach.tsv`
  again. As a control it starts the same follower on the three maps that
  `0x3be8660` and `0x4715a10` do shrink: each store of the smaller length is
  reported (`0x3ed564f`, `0x3ed44af`, `0x3ed5c0f`). `functions.tsv` was written by
  hand from these results and the disassembly; no script checks its last three
  text columns.
- Test results: `tests/test_locus_ust_removal_115.py` runs `check.py`.
- Runtime logs: [offline.log](offline.log). Nothing was executed from the target.

```sh
p=research/work-items/RE-010-i11358-locus-ust-removal
python3 -B $p/check.py
python3 -B $p/follow.py 2500000 0 1   # all sites, about an hour; the table used 40000000 for the 44 that need more
python3 -m pytest -q tests/test_locus_ust_removal_115.py
shasum -a 256 -c $p/MANIFEST.sha256
```

No registry window, normalization mask, denominator or gate change.
