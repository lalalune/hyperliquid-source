# RE-001-node115-function-owners: who owns each function of node #115

- Component ID: all 23 components, the vendored crates and the Rust sysroot (issue #11362)
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Registry commit the tables were built from: `32a3473a5724ae6dc0d66b5fc99a981a54ed81dc`
- Claim status: ownership inference with measured accuracy. "Proved" names the rule class below. It is not a proof of source identity.
- Scope: all 135,313 `.text` frame records (82,661,417 bytes). The tables register, move and withdraw nothing; the reviewed moves are under *Moves made after review*. No gate is requested.

| Class | Functions | Bytes | Functions no window compares | Bytes of those |
| --- | ---: | ---: | ---: | ---: |
| proved | 105,069 | 56,300,933 | 1,451 | 4,680,773 |
| lead | 27,374 | 24,644,358 | 14,583 | 17,275,837 |
| unknown | 2,870 | 1,716,126 | 2,506 | 1,658,310 |

Most proved functions (92,989) are registered windows whose label already carries a symbol. That rule trusts the
registry: it was not checked again here and has no hold-out score. The classes answer "whose code is this", not "does it match".

## Reproduce

Python 3 with capstone 5.0.7, the target at `artifacts/node/115/hl-node`, full Git history (the registry is read with `git show`).
The binary is read as data and never run.

```sh
cd research/work-items/RE-001-node115-function-owners
python3 type_table.py 32a3473a57   # type-owners.tsv
python3 owners.py --check          # rebuilds every table below and the hold-out, and compares them
python3 suspects.py --check        # suspects, tracker-serializers, largest, gaps
```

The first run decodes all functions (about two minutes) into the ignored `work/` folder. `owners.py --commit <commit>` rebuilds the tables for a newer registry.

| File | Content |
| --- | --- |
| `owners.tsv.gz` | one row per function: class, owner, rule, evidence, registered owner, inventories. `compared`: 0 no window, 1 a window starts here, 2 a window overlaps |
| `type-owners.tsv` | 533 types named by serde strings, their owner and its basis |
| `per-owner.tsv` | functions, bytes and compared share per component, crate, sysroot and native library |
| `dex-registry-inventory.tsv` | the missing inventory, with class and rule per row |
| `double-claims.tsv` | functions that two or more inventories list |
| `proposed-moves.tsv` | windows whose registered owner is contradicted |
| `suspects.tsv`, `tracker-serializers.tsv`, `largest.tsv`, `gaps.tsv` | the functions named in the issue, and the largest uncompared ones |
| `summary.json`, `offline.log` | totals with hold-out scores, and the raw run |

## Rules, in the order they are applied

The first rule that answers decides.

- `own-type`: a derive string of the function ("struct T with N elements") names a type whose owner is settled (`type-owners.tsv`).
- `registered-symbol`: registered window; its label holds a mangled or qualified name, read by `labels.py`.
- `registered-component`: registered window; its label names a type or path of the component it is registered under.
- `own-location`: first-party panic Locations of exactly one component, none from a file that travels (see below).
- `crate-location`: library Locations of one crate, only from files that named the registered owner in 95% of five or more windows; never serde files.
- `drop-slot`: first slot of a vtable: compiler-made drop glue, filed under `sysroot:core`.
- `copy`: same masked bytes and same destinations as a proved function.
- `type-unsettled`: names a type whose owner is a guess (bases `split`, `pattern` and `layer`).
- `registered-claim`: registered window whose label names nothing that can be checked.
- `masked-twin`: same masked bytes as an owned function, other destinations.
- `symbol-order`: both nearest named neighbours in address order share an owner.
- `inlined-location`: first-party Locations, but of several components or from a file that travels; the most frequent wins.
- `inventory`: only one mapped inventory lists it.
- `library-location`: other library Locations.
- `vtable-sibling`: other methods of its vtable share an owner.
- `callers-first-party`: all direct callers share one owner, a component.
- `callers-dependency`: all direct callers share one owner, a dependency.

**Own or inlined Location.** A panic Location shows whose source was compiled in, not whose function it is. A source file *travels* when the
functions that hold its Locations also hold Locations of two or more other components. This uses the target only, not the labels.
Utility files (`base/`, `global_constants/`, `l1/src/qtys/`, `l1/src/asset/`, the wire quantity file and the bincode fork) are always treated as
travelling. Only functions whose first-party Locations all come from files that do not travel, of one component, count as proved.

**Conventions.** Derived code belongs to the owner of the type. A function that holds T's derive string belongs to T's owner, also when the outer
symbol is a serde, rmp-serde or serde_json generic with T's visitor inlined. Library generics that name no first-party type stay with the library. Drop glue is
`sysroot:core`, as in most registered drop windows. `L1Map` and lock generics are foundation. The registry does not follow these conventions everywhere.

## Accuracy

Ten passes each hide a tenth of the registry and compare every rule with the hidden owner. The serde crates count as one owner. The last column only
looks at windows whose registered owner is a component; there the answer must be the exact component.

| Class | Rule | Functions | Bytes | Uncompared bytes | Hold-out: same owner | Hold-out: windows labelled first-party |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| proved | own-type | 4,152 | 11,618,742 | 3,404,290 | 697 / 1,531 (46%) | 688 / 695 |
| proved | registered-symbol | 92,989 | 39,114,868 | 0 | - | - |
| proved | registered-component | 5,457 | 3,788,054 | 0 | - | - |
| proved | own-location | 455 | 1,035,904 | 804,530 | 366 / 366 (100%) | 366 / 366 |
| proved | crate-location | 354 | 338,714 | 281,015 | 1,985 / 2,010 (99%) | 0 / 7 |
| proved | drop-slot | 342 | 96,496 | 68,178 | 685 / 783 (87%) | 0 / 94 |
| proved | copy | 1,320 | 308,155 | 122,760 | 18,270 / 18,622 (98%) | 924 / 1,240 |
| lead | type-unsettled | 804 | 1,877,738 | 737,929 | 52 / 687 (8%) | 52 / 230 |
| lead | registered-claim | 10,179 | 5,058,309 | 0 | - | - |
| lead | masked-twin | 338 | 113,737 | 34,215 | 49,202 / 49,596 (99%) | 3,378 / 3,743 |
| lead | symbol-order | 262 | 256,733 | 241,902 | 3,157 / 3,200 (99%) | 0 / 33 |
| lead | inlined-location | 801 | 2,446,609 | 2,446,609 | 696 / 815 (85%) | 696 / 811 |
| lead | inventory | 3,234 | 3,358,125 | 2,884,971 | 1,453 / 2,088 (70%) | 1,453 / 1,873 |
| lead | library-location | 4,717 | 7,038,858 | 6,695,465 | 10,314 / 14,388 (72%) | 0 / 2,088 |
| lead | vtable-sibling | 50 | 1,581 | 1,153 | 363 / 454 (80%) | 0 / 4 |
| lead | callers-first-party | 3,199 | 2,090,682 | 1,954,704 | 2,018 / 3,462 (58%) | 2,018 / 2,919 |
| lead | callers-dependency | 3,790 | 2,401,986 | 2,278,889 | 1,014 / 3,647 (28%) | 0 / 1,718 |

Over hidden windows, what ended as proved agreed in 23,361 of 24,681 cases (95%), and what ended as a lead in 56,593 of 63,756 (89%).

How far these numbers go:

- The scores are not blind. The order of the leads, the serde exclusion in `crate-location` and the two rejections below were chosen after looking at
  hold-out results on the same registry. Treat the scores as an upper bound for new functions.
- `copy` agrees less often on windows labelled first-party (924 / 1,240). The most common misses are destructors that the registry files under a component.
- `own-type` disagrees with the registry mostly by convention: the registry files the window under the serde generic. Against first-party labels it agrees in 688 / 695.
- `copy` and `masked-twin` are inflated. Many registry labels were themselves copied from one twin to the other.
- `own-type` is partly circular: 351 type owners come from registered 25-byte `expecting` functions. Only functions above 64 bytes are scored.
- The reliable file list of `crate-location` is learned outside the hidden tenth.
- Registered windows are not a random sample. They average 506 bytes and the functions no window touches 1,274, so accuracy there may differ.
- **The inlined case, measured:** the most frequent Location named the right component in 696 / 811 (85%), against 100% for own Locations. It is a lead.
- `callers` is the weakest lead. Use it to choose where to look, not to fill an inventory.

Two rules were tried and rejected. A static field-name table used by one type gave the exact component in 70 / 182, probably because
the linker merges equal tables. A function with only serde Locations that is called only by decoders of one owner gave it in 50 / 182.

## Components

| Component | Proved functions | Proved bytes | Compared share of proved bytes | Lead functions | Lead bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| foundation | 4,199 | 3,093,764 | 95.0% | 2,769 | 2,423,457 |
| serialization | 40 | 25,430 | 73.5% | 235 | 110,384 |
| storage | 28 | 50,765 | 67.5% | 183 | 88,371 |
| transport | 77 | 92,902 | 85.7% | 196 | 133,590 |
| consensus | 77 | 179,691 | 20.6% | 766 | 342,076 |
| node-runtime | 126 | 308,678 | 23.5% | 823 | 738,123 |
| abci | 126 | 282,906 | 55.4% | 2,429 | 1,033,245 |
| action-wire | 1,803 | 3,943,460 | 88.3% | 3,481 | 3,099,896 |
| action-dispatch | 0 | 0 | - | 735 | 812,672 |
| exchange | 401 | 1,241,586 | 52.3% | 741 | 853,831 |
| orderbook | 640 | 1,368,488 | 68.4% | 623 | 550,731 |
| risk | 335 | 718,746 | 37.1% | 783 | 650,139 |
| assets | 377 | 652,162 | 60.3% | 831 | 1,064,605 |
| fees | 204 | 470,834 | 63.0% | 210 | 133,634 |
| vaults | 160 | 294,496 | 68.0% | 105 | 76,316 |
| bridge | 145 | 331,672 | 78.0% | 278 | 201,225 |
| evm | 261 | 772,902 | 68.2% | 368 | 335,245 |
| staking | 359 | 855,554 | 75.5% | 352 | 212,161 |
| dex-registry | 195 | 438,705 | 82.1% | 794 | 1,184,782 |
| l1-shared | 246 | 716,477 | 65.2% | 386 | 247,860 |
| info-api | 314 | 209,749 | 100.0% | 350 | 289,325 |
| evm-rpc | 91 | 223,723 | 34.8% | 120 | 41,442 |
| constants | 5 | 564 | 100.0% | 46 | 36,833 |
| **all components** | 10,209 | 16,273,254 | 74.4% | 17,604 | 14,659,943 |
| **vendored crates** | 51,664 | 19,342,977 | 98.9% | 7,459 | 7,897,354 |
| **Rust sysroot** | 30,858 | 13,612,485 | 97.8% | 2,311 | 2,087,061 |
| **native libraries** | 12,338 | 7,072,217 | 100.0% | 0 | 0 |

`per-owner.tsv` has every crate. action-dispatch has nothing proved, and no rule here can prove it. Its patterns in
`research/components.json` are `l1/exchange/impl_execute_action.rs` and an agent-made `handlers/` folder, and neither path occurs in the binary. The exchange
source files that do occur (`impl_user.rs`, `impl_trading.rs` and others) belong to the exchange component.

### Unknown functions

| Reason | Functions | Bytes |
| --- | ---: | ---: |
| no evidence of its own; its callers have different owners | 1,607 | 888,648 |
| only Locations of several libraries | 146 | 365,468 |
| no evidence of its own and no direct caller found | 479 | 205,014 |
| no evidence of its own; its callers have no owner | 229 | 109,960 |
| no evidence of its own; only reached through a table | 356 | 46,431 |
| listed by several inventories | 39 | 45,339 |
| equally many first-party Locations of several components | 12 | 42,850 |
| names type T, whose component is not settled | 2 | 12,416 |

## Double claims

639 functions are listed by two or more inventories (the issue counted 595 earlier). 158 are settled for one claimant, 3 are proved to belong to
none of them, 236 have only a lead towards one claimant, and 242 stay open. `double-claims.tsv` gives the evidence for each.

## Windows under a questionable owner

The tables move nothing; `proposed-moves.tsv` lists each window with its evidence. The review under *Moves made after review* acted on the first two kinds.

| Kind | Windows |
| --- | ---: |
| dependency tag on derived code of a first-party type | 1,437 |
| drop glue counted as a component | 99 |
| label and component disagree | 253 |
| other component, source file | 39 |
| other component, type table | 30 |
| unsettled type | 428 |
| window has no real owner yet | 443 |

- `dependency tag on derived code of a first-party type` is one policy question, not that many errors: does a decoder with T's visitor inlined belong to T's owner?
- `window has no real owner yet` are foundation placeholders such as "MessagePack struct reader".
- `label and component disagree` trusts only the label text. It needs a look at each window.
- `unsettled type` waits for the two type decisions under Next.

### Functions named in the issue

- **0x2aeaef0** (22,372 bytes): node-runtime, lead. It holds 17 Locations of `node/src/node.rs` and `node/src/hl_node.rs` against 6 of
  `info_server/src/abci_state_info_handler.rs`, and its only caller holds `hl_node.rs` Locations. action-wire, node-runtime and info-api all list it.
- **0x2bac580, 0x5479010, 0x44643f0**: the same masked body three times, the variant reader of `MainOrHip3`. Each has one direct caller and that caller names the type. All three
  belong to dex-registry. 0x44643f0 is the odd one: it is registered with a dependency tag.
- **The eight abci windows** (0x28a6990, 0x28a7a80, 0x28a81d0, 0x28a8ea0, 0x5370490, 0x5370950, 0x5371b90, 0x53735b0): neither abci nor bridge, but l1-shared. They
  write the fields `name`, `hsc`, `i`. The three field readers for those names (0x18b42c0, 0x3038d70, 0x48810e0) have 30 direct callers, and
  all 30 name `RawSignatureTracker`, whose source file is `l1/src/raw_signature_tracker.rs`. The functions are generic: bridge state calls these eight.
  [RE-001-node115-raw-signature-tracker-owner](../RE-001-node115-raw-signature-tracker-owner/README.md) tied 42 of the 60 writers to a tracker field by
  struct offset and moved the 25 abci and bridge windows. The 60 are now registered as l1-shared 57, not registered 3.

`largest.tsv` covers the 20 largest uncompared functions. Five of the largest six hold only serde Locations and are called only by a function that names `Exchange`. They read
parts of the exchange state, but by the rejected rule above that is not enough to give them to exchange.

`gaps.tsv` lists the `.text` ranges that no frame record covers. No owner is given for them.

## Moves made after review

The 89 windows whose own source file or type path names another component (`other component, source file` and `other component, type table` above) were
reviewed one by one. `move-review.tsv` gives the verdict and the reason for each.

- 83 hold. 74 changed owner here (commit `bbb4b1cf3f`), all with their component field and label. Two of the 74, the timed and recording
  cvalidator handlers `0x560fa10` and `0x560ff80`, had been moved from action-dispatch to exchange an hour earlier by `4164c8a4c8`,
  so for them the row only records the old owner. Ids, extents, sources and evidence are unchanged. The other 9 (NoVoter and Round, consensus to l1-shared) had already been moved by RE-008-node115-consensus-owner-corrections. Two of the 74 are alloy `LogData` functions: they are filed
  under foundation with the `vendored-crates` tag, like the two other LogData windows.
- 6 do not hold, and the type table was wrong for them. `Mempool` is the l1 EVM mempool held by `BuildBlockContext`, not `node/src/consensus/mempool.rs`, so its
  three decoders stay with evm. `ErrDurGuard` is decoded from Exchange and Oracle in l1, which the node crate cannot be part of; its three decoders stay with foundation.
  `type_table.py` now has a `layer` basis for this case. A type whose `expecting` windows say consensus, node-runtime, info-api or evm-rpc, but whose
  decoders are reached only from decoders of l1 types, takes the component of that l1 holder, or none if the holders differ. It is a lead, never proof.
  11 types get it: Mempool and BuildBlockContext go to evm; ErrDurGuard has no single holder; MakeQuorumState, PriorityDequeEntry, PriorityKey,
  PriorityTracker, GossipPriorityParams, PriorityRateDelayParams, ValidatorHardPolicy and ValidatorL1StreamTracker go to the l1 component that holds them.
- 4 moves rest only on Locations of one file, which an inlined callee could also bring: `0x38c2580` (evm/hash.rs), `0x3915d30` (evm_db.rs), `0x3c43150`
  (perp_meta.rs) and `0x446bf60` (oracle.rs). For three of them the windows next to them in address order are registered to the new owner, which supports the
  move without proving it. `0x3915d30` has mixed neighbours.

- evm-lead review (issue #3918, 2026-12-17) moved 14 more windows, appended to `moved-windows.tsv`. Five JSON readers of evm wire types
  (`SealedHeaderWire`, `Mempool`, `TransactionSignedWire`, `SealedBlockWire`, `BuildBlockContext`) go from foundation to evm, per the
  Mempool and BuildBlockContext ruling above and the same move made earlier for the `EvmTxLookup` and `ReceiptWire` readers. Seven exact copies
  with differing callees that the bulk copy job had filed under abci are helpers whose only caller is the `HyperEvm` writer `0x434af20`
  (keys `l1_to_evm_native_token_queue`, `l1_to_evm_erc20_queue`, `disabled_core_writer_actions`, `mempool`, ...) or the `Mempool`
  writer `address_to_txs` under it; they go to evm. Two more copies whose only caller is the alloy `Header` writer `0x432adb0`
  (camelCase keys such as `logsBloom`) go to foundation with the `vendored-crates` tag. Ids, extents, sources and evidence are unchanged;
  the labels gain the field or caller in front of the old text.

Three label-only `Chain` candidates were checked through their specialized `variant_seed` callees and relocated variant-name tables (issue #11362). Only `0x268fe60` is `Chain` and moves to constants. `0x23c1930` is `GovCategory` and stays in action-wire; `0x2690710` is `BoleOperation` and moves to exchange. The two mislabels are corrected. The shared 643-byte outer body is only a shape match and is not used as type evidence. See [RE-001-node115-chain-decoder-owners](../RE-001-node115-chain-decoder-owners/README.md).

`moved-windows.tsv` lists every window this packet moved with its old component, dependency tag and label. Packets built before a move select their
inputs by component. `moved.py` `restore()` gives them the registry as they saw it, so their replays still reproduce. These scripts and tests call it:
`RE-001-i3925-vaults-relocations`, `RE-004-node115-assets-mapped-inventory`, `RE-006-i3915-orderbook-relocations-wave1`, `RE-007-i3916-risk-relocations`,
`RE-007-node115-dex-registry-cgu-unwind-identity`, `RE-001-i3928-staking-relocations`, `RE-009-i3910-storage-relocations-wave4`,
`RE-009-i3923-abci-relocations-wave2-115`, `RE-009-i3928-staking-relocations-wave2-115`, and the tests of the alt state decoders, the exact-copy registration and
the order-book FDE rebuild. The staking identity batch 17 test now expects exchange for its one moved window.

## What this does not show

- No inventory is closed. 24,644,358 bytes rest on leads and 1,716,126 bytes have no owner.
- `registered-symbol` and `registered-component` repeat what the registry says. A wrong label stays wrong here unless a type or Location contradicts it.
- The registry owner of a type can itself be a nearest-neighbour choice. 47 types have reviewers under different components.

## Next

1. Decide the owner of action payload types. Every observed action source file is in `l1/src/action/`, which points to action-wire for 58 types now kept as leads.
2. Decide whether decoders with an inlined first-party visitor leave the dependency tag.
3. Define action-dispatch by something the binary shows, or fold it into exchange.
4. Review the `label and component disagree` and `unsettled type` windows; the source-file and type-path moves are done.
5. Compare the uncompared proved functions, 4,680,773 bytes, which now have an owner.
