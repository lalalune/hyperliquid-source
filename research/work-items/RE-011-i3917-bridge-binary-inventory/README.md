# RE-011 #3917: function list of the bridge, decided from the binary

- Component: `bridge` (part of #3917). No gate changes; the identity gate stays false. Nothing is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
  The binary is read as data and never run.
- Question: which functions make up the bridge, if the list is not taken from the registry?
- Replaces the count of [RE-011 bridge function inventory](../RE-011-i3917-bridge-function-inventory/README.md), which
  counted registered windows and so could not show a gap.

## After the owner moves

[RE-001-node115-four-list-owner-moves](../RE-001-node115-four-list-owner-moves/README.md) moved the registry rows of this list to their owners.
The tables and the offline log of this packet are recomputed after it: **424 functions**, 418 raw-equal, 6 equal outside relocation fields.
`0x2922b10` got [its window](../RE-011-i3917-bridge-settle-expired/README.md) after that move. Rows that main registers under bridge without an agreed new owner are now counted here as `undecided`; 21 constant-key field writers are library code, and `0x4da96b0` stays with foundation by ruling.
The sections below describe the first version of the list; where they say that rows still carry an old owner, that is done.

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| Registered under bridge without a dependency tag (old count) | 370 | 403,816 |
| of these, used only by another component: not counted | 53 | 33,958 |
| of these, counted | 317 | 369,858 |
| Counted, but registered under another owner or tag, or not at all | 119 | 170,750 |
| **Counted** | **436** | **540,608** |

Of the 436, 156 are raw-equal, 279 are equal outside relocation fields and one (`0x2922b10`) has no window. 8 of the 436
are undecided and keep the owner they have on main. [open.tsv](open.tsv) lists the 280 that must still be matched, largest
first. [inventory.tsv](inventory.tsv) gives the decision and the evidence for all 5,767 functions examined.

**Missing until now.** `0x2922b10` (4,382 bytes, no window, found by no rule) is the third compiled instance of the Bridge2 step
of the block start. `0x2bdf8f0` passes it `&Bridge2` (`lea rdi, [r15+0xba0]`) at the place where `0x54a9c70` and
`0x54b66b0` call `0x5afedf0` and `0x5aff7c0` (l1/src/bridge2.rs:477). It calls copies of eight of the nine functions of
64 bytes or more that each twin calls; the ninth (0x53758a0) has no copy among them.

**Counted, registered elsewhere** (118 with a window):

| Owner on main | Functions | What they are |
| --- | ---: | --- |
| foundation, vendored-crates | 12 | readers of EthEventId and BridgeValidatorSet; the derive text of the type is in them |
| foundation, vendored-crates | 21 | writers of one Bridge2 field; the key is in the body and only Bridge2 writers call them |
| bridge, vendored-crates | 28 | 3 EthEventId readers, 18 Bridge2 field writers, 7 ABI encoders of bridge requests |
| exchange | 14 | readers of UsdcRouting, the Bridge2 field `r`; no other type holds it |
| action-wire | 16 | EthEventKind and `r` readers and writers, vote rows, a validator set parser |
| l1-shared | 12 | 11 readers of UserAndNonce, which only Bridge2 uses, and one vote row writer |
| foundation | 11 | DepositVoteStats readers, FinishedDeposit and vote row writers, one Bridge2 map writer |
| consensus | 4 | vote row writers that only Bridge2 writers use |

**Registered under bridge, used only elsewhere** (53; 31 raw-equal, 22 not): 22 action-wire (visitors and writers of the action
payloads, as in commit `b7c336cb98`), 17 staking (PendingWithdrawals, TotalWithdrawal, the CStaking and jailing trackers),
11 abci (vote rows of other trackers, block events, oracle history), 3 evm (DestinationChainId). They keep their windows and their open
work; only this count leaves them out.

## How a function is decided

[scan.py](scan.py), [features.py](features.py), [rules.py](rules.py), [spec.py](spec.py) and [anchors.tsv](anchors.tsv)
decode all 135,313 functions once and choose candidates by Location, derive text, name, call graph and position. They do not read
the registry. [inventory.py](inventory.py) then examines the 4,228 bridge candidates, every function whose users are all in
the bridge at any depth, and every window registered under bridge:

1. `bridge` if its own derive text names only bridge types, all its first-party Locations are in bridge files, it is a known
   handler or request encoder, or it writes a Bridge2 field for a Bridge2 writer.
2. [decisions.tsv](decisions.tsv) holds the 128 decisions made by reading. Each states what the call graph must show: every
   path up ends in the bridge, none does, or both. The script refuses the decision if the call graph says otherwise.
3. `library` if main tags it as a dependency and rule 1 does not apply. 3,387 of these are reached from the bridge only. They
   need windows and evidence, but are not bridge functions.
4. Generic code used by several components keeps its owner on main. Maps are foundation and vote trackers are l1-shared, also
   when only the bridge uses the instance.
5. `undecided` otherwise, with what would decide it.

`paths` in the table is the call-graph answer: calls, GOT calls, address references and vtable slots are followed upward
until a function that names a type or a first-party file; generic vote trackers are looked through.

## Observed, inferred, open

- Observed: extents, call edges, texts, Locations and the callee copies of `0x2922b10`.
- Inferred: that a function whose every path up ends in the bridge, and that reads or writes a bridge record, is bridge code. Type
  names for records without a derive text (fields `nv`, `ne`; `u`, `n`) come from their fields and their copies.
- 11 functions are undecided. Counted, because main has them under bridge: `0x51fd0d0`, `0x51b4620`, `0x4353110`, `0x2bee670`,
  `0x54c9a90`, `0x54c9b80`, `0x3cfb7c0`, `0x3cfff90`. Not counted: `0x3669cd0`, `0x535b1f0`, `0x4de75d0`.
- 15 users of counted functions have no registered window (`summary.json`). Two of them, `0x3968880` and `0x396d0a0`, are serde code that
  only bridge readers use.
- No owner in the registry changes here, so 118 counted functions also appear in the totals of other components until their
  windows move. UserAndNonce is recorded as l1-shared in RE-001-node115-function-owners; the call graph disagrees.
- An indirect call through a register has no static target. A function reached only that way, without a name, would be missed.

## Reproduce

Python 3.12 with capstone. The first run decodes the binary (about two minutes) into `work/bridge-inventory-cache/`.

```
python3 research/work-items/RE-011-i3917-bridge-binary-inventory/inventory.py --check
python3 tools/run_tests.py --only tests/test_bridge_binary_inventory_115.py
```

[offline.log](offline.log) is the output of `--check`: the extents against a second reader, all decisions again, and six corruption
controls. The scanner and the rules were written for the four inventories of #3911, #3912, #3913 and #3917.
