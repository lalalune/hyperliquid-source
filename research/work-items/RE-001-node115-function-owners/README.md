# RE-001-node115-function-owners: who owns each function of node #115

- Component ID: all 23 components, the vendored crates and the Rust sysroot (issue #11362)
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Registry commit the tables were built from: `9f641c3d1595b6eea2d0a3686ae5d7fc7c47c512`
- Claim status: ownership inference with measured accuracy. "Proved" names the rule class below. It is not a proof of source identity.
- Scope: all 135,313 `.text` frame records (82,661,417 bytes). No window is registered, moved or withdrawn. No gate is requested.

| Class | Functions | Bytes | Functions no window compares | Bytes of those |
| --- | ---: | ---: | ---: | ---: |
| proved | 102,983 | 55,369,962 | 2,289 | 6,408,674 |
| lead | 28,708 | 25,465,134 | 17,657 | 19,246,366 |
| unknown | 3,622 | 1,826,321 | 3,434 | 1,775,295 |

Most proved functions (90,933) are registered windows whose label already carries a symbol. That rule trusts the
registry: it was not checked again here and has no hold-out score. The classes answer "whose code is this", not "does it match".

## Reproduce

Python 3 with capstone 5.0.7, the target at `artifacts/node/115/hl-node`, full Git history (the registry is read with `git show`).
The binary is read as data and never run.

```sh
cd research/work-items/RE-001-node115-function-owners
python3 type_table.py 9f641c3d15   # type-owners.tsv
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
- `type-unsettled`: names a type whose owner is a guess (bases `split` and `pattern`).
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
| proved | own-type | 4,401 | 12,256,883 | 5,063,348 | 410 / 1,228 (33%) | 401 / 415 |
| proved | registered-symbol | 90,933 | 37,875,073 | 0 | - | - |
| proved | registered-component | 4,980 | 3,441,593 | 0 | - | - |
| proved | own-location | 460 | 1,047,893 | 815,847 | 352 / 361 (98%) | 352 / 361 |
| proved | crate-location | 269 | 290,082 | 249,325 | 1,937 / 1,963 (99%) | 0 / 9 |
| proved | drop-slot | 407 | 104,296 | 78,451 | 661 / 748 (88%) | 0 / 84 |
| proved | copy | 1,533 | 354,142 | 201,703 | 17,768 / 18,031 (99%) | 837 / 1,065 |
| lead | type-unsettled | 586 | 1,369,305 | 686,180 | 33 / 565 (6%) | 33 / 128 |
| lead | registered-claim | 8,801 | 4,420,084 | 0 | - | - |
| lead | masked-twin | 628 | 208,456 | 175,367 | 48,506 / 48,789 (99%) | 3,055 / 3,310 |
| lead | symbol-order | 286 | 310,203 | 295,057 | 3,116 / 3,144 (99%) | 0 / 18 |
| lead | inlined-location | 822 | 2,459,464 | 2,459,464 | 673 / 788 (85%) | 673 / 784 |
| lead | inventory | 3,794 | 3,772,270 | 3,320,338 | 1,102 / 1,478 (75%) | 1,102 / 1,289 |
| lead | library-location | 5,479 | 7,928,355 | 7,576,365 | 10,099 / 13,940 (72%) | 0 / 1,887 |
| lead | vtable-sibling | 73 | 1,917 | 1,826 | 283 / 403 (70%) | 0 / 3 |
| lead | callers-first-party | 3,671 | 2,251,483 | 2,108,233 | 1,880 / 3,197 (59%) | 1,880 / 2,657 |
| lead | callers-dependency | 4,568 | 2,743,597 | 2,623,536 | 1,003 / 3,384 (30%) | 0 / 1,475 |

Over hidden windows, what ended as proved agreed in 22,513 of 23,769 cases (95%), and what ended as a lead in 55,402 of 61,759 (90%).

How far these numbers go:

- The scores are not blind. The order of the leads, the serde exclusion in `crate-location` and the two rejections below were chosen after looking at
  hold-out results on the same registry. Treat the scores as an upper bound for new functions.
- `copy` agrees less often on windows labelled first-party (837 / 1,065). The most common misses are destructors that the registry files under a component.
- `own-type` disagrees with the registry mostly by convention: the registry files the window under the serde generic. Against first-party labels it agrees in 401 / 415.
- `copy` and `masked-twin` are inflated. Many registry labels were themselves copied from one twin to the other.
- `own-type` is partly circular: 379 type owners come from registered 25-byte `expecting` functions. Only functions above 64 bytes are scored.
- The reliable file list of `crate-location` is learned outside the hidden tenth.
- Registered windows are not a random sample. They average 493 bytes and the functions no window touches 1,173, so accuracy there may differ.
- **The inlined case, measured:** the most frequent Location named the right component in 673 / 784 (85%), against 98% for own Locations. It is a lead.
- `callers` is the weakest lead. Use it to choose where to look, not to fill an inventory.

Two rules were tried and rejected. A static field-name table used by one type gave the exact component in 66 / 179, probably because
the linker merges equal tables. A function with only serde Locations that is called only by decoders of one owner gave it in 42 / 167.

## Components

| Component | Proved functions | Proved bytes | Compared share of proved bytes | Lead functions | Lead bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| foundation | 3,956 | 2,998,945 | 90.4% | 2,819 | 2,390,544 |
| serialization | 40 | 25,430 | 73.5% | 192 | 103,204 |
| storage | 36 | 53,917 | 32.5% | 132 | 70,724 |
| transport | 77 | 92,902 | 67.0% | 184 | 133,411 |
| consensus | 110 | 246,139 | 31.1% | 917 | 493,799 |
| node-runtime | 208 | 551,311 | 32.1% | 791 | 656,367 |
| abci | 130 | 300,171 | 46.1% | 2,379 | 1,026,453 |
| action-wire | 1,788 | 3,983,659 | 83.9% | 3,471 | 3,069,622 |
| action-dispatch | 0 | 0 | - | 754 | 846,800 |
| exchange | 411 | 1,257,882 | 39.7% | 653 | 712,278 |
| orderbook | 604 | 1,340,338 | 26.6% | 606 | 512,588 |
| risk | 335 | 754,721 | 31.3% | 722 | 579,519 |
| assets | 372 | 650,757 | 56.7% | 811 | 1,056,847 |
| fees | 197 | 467,206 | 56.6% | 180 | 108,574 |
| vaults | 156 | 293,561 | 60.1% | 111 | 80,207 |
| bridge | 135 | 327,621 | 77.8% | 261 | 210,247 |
| evm | 261 | 772,902 | 53.7% | 333 | 251,043 |
| staking | 359 | 855,554 | 67.9% | 353 | 206,271 |
| dex-registry | 196 | 454,650 | 76.4% | 809 | 1,167,319 |
| l1-shared | 239 | 724,358 | 58.4% | 155 | 97,600 |
| info-api | 314 | 209,749 | 100.0% | 341 | 285,564 |
| evm-rpc | 91 | 223,723 | 33.6% | 128 | 42,103 |
| constants | 5 | 564 | 100.0% | 43 | 35,833 |
| **all components** | 10,020 | 16,586,060 | 64.8% | 17,145 | 14,136,917 |
| **vendored crates** | 50,746 | 18,543,637 | 98.9% | 8,703 | 8,886,109 |
| **Rust sysroot** | 29,882 | 13,168,120 | 97.2% | 2,858 | 2,442,074 |
| **native libraries** | 12,335 | 7,072,145 | 100.0% | 2 | 34 |

`per-owner.tsv` has every crate. action-dispatch has nothing proved, and no rule here can prove it. Its patterns in
`research/components.json` are `l1/exchange/impl_execute_action.rs` and an agent-made `handlers/` folder, and neither path occurs in the binary. The exchange
source files that do occur (`impl_user.rs`, `impl_trading.rs` and others) belong to the exchange component.

### Unknown functions

| Reason | Functions | Bytes |
| --- | ---: | ---: |
| no evidence of its own; its callers have different owners | 1,896 | 970,447 |
| only Locations of several libraries | 146 | 365,468 |
| no evidence of its own and no direct caller found | 773 | 210,004 |
| no evidence of its own; its callers have no owner | 275 | 123,614 |
| no evidence of its own; only reached through a table | 476 | 55,032 |
| listed by several inventories | 42 | 46,490 |
| equally many first-party Locations of several components | 12 | 42,850 |
| names type T, whose component is not settled | 2 | 12,416 |

## Double claims

633 functions are listed by two or more inventories (the issue counted 595 earlier). 146 are settled for one claimant, 3 are proved to belong to
none of them, 233 have only a lead towards one claimant, and 251 stay open. `double-claims.tsv` gives the evidence for each.

## Windows under a questionable owner

The tables move nothing; `proposed-moves.tsv` lists each window with its evidence. The review under *Moves made after review* acted on the first two kinds.

| Kind | Windows |
| --- | ---: |
| dependency tag on derived code of a first-party type | 1,380 |
| drop glue counted as a component | 89 |
| label and component disagree | 293 |
| other component, source file | 86 |
| other component, type table | 3 |
| unsettled type | 278 |
| window has no real owner yet | 490 |

- `dependency tag on derived code of a first-party type` is one policy question, not that many errors: does a decoder with T's visitor inlined belong to T's owner?
- `window has no real owner yet` are foundation placeholders such as "MessagePack struct reader".
- `label and component disagree` trusts only the label text. It needs a look at each window.
- `unsettled type` waits for the two type decisions under Next.

### Functions named in the issue

- **0x2aeaef0** (22,372 bytes): node-runtime, lead. It holds 17 Locations of `node/src/node.rs` and `node/src/hl_node.rs` against 6 of
  `info_server/src/abci_state_info_handler.rs`, and its only caller holds `hl_node.rs` Locations. action-wire, node-runtime and info-api all list it.
- **0x2bac580, 0x5479010, 0x44643f0**: the same masked body three times, the variant reader of `MainOrHip3`. Each has one direct caller and that caller names the type. All three
  belong to dex-registry. 0x44643f0 is the odd one: it is registered with a dependency tag.
- **The eight abci windows** (0x28a6990, 0x28a7a80, 0x28a81d0, 0x28a8ea0, 0x5370490, 0x5370950, 0x5371b90, 0x53735b0): probably neither abci nor bridge, but l1-shared. They
  write the fields `name`, `hsc`, `i`. The three field readers for those names (0x18b42c0, 0x3038d70, 0x48810e0) have 30 direct callers, and
  all 30 name `RawSignatureTracker`, whose source file is `l1/src/raw_signature_tracker.rs`. The functions are generic: bridge state calls these eight.
  60 functions write the three fields; they are registered as abci 18, bridge 5, consensus 32, not registered 5. This is an inference from field names, so it is
  not in `proposed-moves.tsv`.

`largest.tsv` covers the 20 largest uncompared functions. Five of the largest six hold only serde Locations and are called only by a function that names `Exchange`. They read
parts of the exchange state, but by the rejected rule above that is not enough to give them to exchange.

`gaps.tsv` lists the `.text` ranges that no frame record covers. No owner is given for them.

## Moves made after review

The 89 windows whose own source file or type path names another component (`other component, source file` and `other component, type table` above) were
reviewed one by one. `move-review.tsv` gives the verdict and the reason for each.

- 83 hold. 74 changed owner here, all with their component field and label; ids, extents, sources and evidence are unchanged. The other 9 (NoVoter and
  Round, consensus to l1-shared) had already been moved by RE-008-node115-consensus-owner-corrections. Two of the 74 are alloy `LogData` functions: they are filed
  under foundation with the `vendored-crates` tag, like the two other LogData windows.
- 6 do not hold, and the type table was wrong for them. `Mempool` is the l1 EVM mempool held by `BuildBlockContext`, not `node/src/consensus/mempool.rs`, so its
  three decoders stay with evm. `ErrDurGuard` is decoded from Exchange and Oracle in l1, which the node crate cannot be part of; its three decoders stay with foundation.
- 4 moves rest only on Locations of one file, which an inlined callee could also bring: `0x38c2580` (evm/hash.rs), `0x3915d30` (evm_db.rs), `0x3c43150`
  (perp_meta.rs) and `0x446bf60` (oracle.rs). For three of them the windows next to them in address order are registered to the new owner, which supports the
  move without proving it. `0x3915d30` has mixed neighbours.

`moved-windows.tsv` lists every window this packet moved with its old component, dependency tag and label. Packets built before a move select their
inputs by component. `moved.py` `restore()` gives them the registry as they saw it, so their replays still reproduce. These scripts and tests call it:
`RE-001-i3925-vaults-relocations`, `RE-004-node115-assets-mapped-inventory`, `RE-006-i3915-orderbook-relocations-wave1`, `RE-007-i3916-risk-relocations`,
`RE-007-node115-dex-registry-cgu-unwind-identity`, `RE-001-i3928-staking-relocations`, `RE-009-i3910-storage-relocations-wave4`,
`RE-009-i3923-abci-relocations-wave2-115`, `RE-009-i3928-staking-relocations-wave2-115`, and the tests of the alt state decoders, the exact-copy registration and
the order-book FDE rebuild. The staking identity batch 17 test now expects exchange for its one moved window.

## What this does not show

- No inventory is closed. 25,465,134 bytes rest on leads and 1,826,321 bytes have no owner.
- `registered-symbol` and `registered-component` repeat what the registry says. A wrong label stays wrong here unless a type or Location contradicts it.
- The registry owner of a type can itself be a nearest-neighbour choice. 29 types have reviewers under different components.

## Next

1. Decide the owner of action payload types. Every observed action source file is in `l1/src/action/`, which points to action-wire for 58 types now kept as leads.
2. Decide whether decoders with an inlined first-party visitor leave the dependency tag.
3. Define action-dispatch by something the binary shows, or fold it into exchange.
4. Review the source-file moves first: they have the strongest evidence.
5. Compare the uncompared proved functions, 6,408,674 bytes, which now have an owner.
