# RE-004: the fees function list, decided from the binary (issue 3913)

- Component: `fees`. No gate changes; the identity gate stays false. Part of #3913.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Question: which functions of #115 are fees, without taking the registry as the answer?
- Reason: the [independent review of the fees gate](../RE-004-node115-fees-independent-review/README.md) found fees functions that a count
  derived from the registry could not see.
- No function was matched and no registry row was changed.

## After the owner moves

[RE-001-node115-four-list-owner-moves](../RE-001-node115-four-list-owner-moves/README.md) moved the registry rows of this list to their owners.
The tables and the offline log of this packet are recomputed after it: **488 functions**, 469 raw-equal, 18 equal outside relocation fields
(compare states of that day; 0x2ed6590 was added when 255f0f6779 matched it). `SubBuilder` went to orderbook, `UnvalidatedHip3DeployerFee` and the field visitors of actions to action-wire, and 20 constant-key field writers are library code by ruling.
The sections below describe the first version of the list; where they say that rows still carry an old owner, that is done.

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| Counted as fees | **562** | 802,279 |
| of these raw-equal | 97 | 4,607 |
| equal outside relocation fields | 462 | 788,947 |
| without any window | 3 | 8,725 |

The count was 432 ([old inventory](../RE-004-node115-fees-function-inventory/README.md)): 77 raw-equal, 355 equal outside relocation
fields. [summary.json](summary.json) splits the new count by rule and by owner on main. Compare states come from
`tools/byte_progress.py` over the registry of commit `bec987085e`; they do not say how an operand was produced.

By owner on main, the 562 are:

| Owner on main | Functions | Why counted |
| --- | ---: | --- |
| `fees` | 435 | kept; the old count had 432, and the registry has grown since |
| `fees` or `foundation`, tagged vendored-crates | 105 | a serde reader or writer with the derived code of a fees type inlined |
| `foundation`, no tag | 18 | readers of `ReferralState`, `ScaledAndRawVlm`, `AddCrossScaledVlm` and their list readers |
| `action-wire`, tagged vendored-crates | 1 | `0x3a54680`, derive text of a fees type |
| not registered | 3 | below |

## Still to match, largest first ([to-match.tsv](to-match.tsv))

| Start | Bytes | What it is |
| --- | ---: | --- |
| `0x3c10000` | 4,750 | settles a spot fill: volumes and fee ledger |
| `0x44896f0` | 3,186 | settles a perpetual fill: daily volume lanes and fee ledger |
| `0x3c1ba40` | 789 | JSON writer of the day rates {b, n, e}; twin of the counted `0x5497eb0` and `0x28b6160`, only caller `0x465f420` |

A further 462 counted functions are equal only outside their relocation fields.

The review also named `0x44859a0` (3,565 bytes) and `0x3c0e500` (4,205). They compute fees, but hold Locations of
`clearinghouse/cl_trait.rs` and `spot_clearinghouse/cl_trait.rs`, and landed packets settle them for risk. They are not counted here.
Like `0x3c0c8b0` (4,670) they have no window, so fees behaviour depends on three unmatched risk functions.

## How a function is decided

[fees_inventory.py](fees_inventory.py) decides 4,361 candidates; [fees.tsv](fees.tsv) has one row each. In this order:

1. **By hand** ([decisions.tsv](decisions.tsv), 114 functions). Each row has a reason and, for most, conditions that `--check` tests in the
   binary: exact callers, a call, a string, a Location, a visitor's type. Rows without conditions rest on the packet they cite.
2. **Derive text**: the function holds "struct X with N elements" or the like for a fees type.
3. **Type name**: it passes the bare name of a fees type, and names no more types of others.
4. **Expected type**: it uses the serde `Expected` vtable whose `expecting` text names a fees type, and is longer than 140 bytes. Shorter
   users are serde's default methods and stay with the library.
5. **Registered under fees without a tag**: kept, with the evidence that [rules.py](rules.py) finds.
6. **Field writer**: writes one field and is called only by one counted fees writer.
7. Everything else: the owner on main; or `not-fees` if its Locations are in files of others; or `undecided`.

The owner of a type comes from [RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md). The call graph, strings and
Locations come from scan.py, features.py and rules.py, which do not open the registry. The registry is used for step 5, the owner in
step 7, and the status columns.

## Proved, inferred, open

Proved from the bytes: extents, derive texts, vtables, call edges and Locations. That a reader is the derived reader of the named type
follows from them.

Inferred:

- That a named type is fees follows the type table, not a Location. The two fill writers have no Location of a fees file. They are counted
  because #3913 names settlement and volume, they write the fee ledger, and nothing else claims them.
- `0x3c10000` holds one Location of `l1/src/spot_meta.rs`, for token decimals. A Location in another file would overturn the decision.

Open:

- **81 registered fees functions have no evidence from any rule** (`owner-on-main` in fees.tsv). They keep their owner because nothing
  proves another. Most write or read the volume types; the weakest are `0x3d1e770`, `0x3d25c00` and `0x44e9f40`, which nothing seems to
  reference, the open-order rows `0x2a8a600`, `0x2a8a770` and `0x2a8aa70`, and the account clones `0x2cd7450`, `0x3f47190`,
  `0x44e8ae0`, `0x5659c30` and `0x5b56360`.
- **17 counted functions look like another component's.** They stay until a packet moves them. To action-wire: `0x23ca820`, `0x23ca930`,
  `0x44660a0`, `0x44661b0`, `0x535cef0`, `0x288d410`, `0x288d530`, `0x3bddc00`, `0x3bddd20`, `0x58dba80`, `0x292d2d0`, `0x46969f0`,
  `0x53d6390`. To orderbook: `0x2d48450`. To the owner of `AgentTracker`: `0x2923ef0`, `0x4227fe0`, `0x5b07dc0`.
- **7 counted functions are undecided**: the writers of {scale, growthMode} `0x28c1840`, `0x28c1d30`, `0x36a6f50`, `0x5199ec0`,
  `0x519a2b0`, and `0x54c6a10`, `0x54c6c90`.
- **23 unregistered functions are undecided and not counted.** They only call fees functions, directly or through
  others, or sit beside one, and hold no Location. Their rows say what would decide them. The strongest are `0x241a3c0`, `0x593be40` and `0x593cad0`, which drive a spot fill,
  and `0x2f10640`, which calls only the token volume total.
- **18 functions are counted here and registered under foundation without a tag.** Until the registry moves them, both components count
  them. The move to fees is proposed, not done. Main tags 106 other counted functions as dependency code; the old fees count left
  those out, and their tags should go too.
- The owner of `SubBuilder` is disputed: the type table says fees, but #115 reads it only inside `OrderBuilderInfo`. Its readers are
  counted here; its writers stay with action-wire.

## Checks

```
python3 -B fees_inventory.py --check    # decide again and compare; five corruption controls
python3 -B fees_inventory.py --live     # what the registry changed since
```

The first run scans the node (about a minute) and keeps the result in `work/fees-binary-inventory/`. [offline.log](offline.log) is the
output of `--check`. The status columns of fees.tsv are a snapshot; `--check` does not compare them with a later registry.
