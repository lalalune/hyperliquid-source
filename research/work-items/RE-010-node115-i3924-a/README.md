# RE-010 #3924 • Action 65 small-map effects

Does an admitted evmUserModify(false) for a missing signer leave a record, and what survives subsequent changes?

Linux x86-64 node #115 at artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base bf0aa906413e5f939677e90712503e713629347f. Independent MIT Rust with the checkout's action-wire crate.

## Issue assessment

The supplied lalalune/hyperliquid-source #3924 checklist still has valid handler-effect work. No live issue metadata was available offline. The 16 residual wrappers are stale per RE-010-node115-dispatch-arm-emulation (276 complete). Catalogue byte-coverage.json lists 669 action-dispatch windows and 671047 bytes. Seed candidates are empty. The earlier arm 65 probe populates an occupied tree leaf and checks disabled, skip and set. RE-010-node115-evm-handlers identifies the flag write. src/action-dispatch/src/selection.rs tracks a byte per address. src/hl-node/src/block_actions.rs Step::BigBlocks removes membership on false. That projection answers a boolean query but cannot distinguish absent from a retained false row.

This packet adds a differential through the deque search, row construction, circular insertion and repeated updates. No registry candidate or identity claim.

## Replay from repository root

```sh
bash research/work-items/RE-010-node115-i3924-a/replay.sh
```

The script builds offline with Rust 1.95.0 (59807616e), runs Python 3.12.3 and compares stdout to offline.log before checking the manifest. Input SHA is enforced by tools/x86_115.py. Initial checks were make doctor and make verify (the latter stops at the pre-existing tools/elf_index.py packet digest mismatch). Inspection used GNU binutils 2.42 and work/index/node-115-fde.tsv.

```sh
objdump -Mintel -d --start-address=0x2c1d590 --stop-address=0x2c1da4b artifacts/node/115/hl-node
objdump -Mintel -d --start-address=0x2424400 --stop-address=0x242456b artifacts/node/115/hl-node
objdump -Mintel -d --start-address=0x24c05c0 --stop-address=0x24c06c9 artifacts/node/115/hl-node
readelf -rW artifacts/node/115/hl-node | grep 64df568
```

## Observations and interpretation

offline.log records exact FDE ranges and traversed direct call sites for each copy. Central 0x2c1d8a1 checks enabled before the payload comparison at 0x2c1d8b3. Disabled returns 0x0f with tag 0x92, including payload 2. Enabled 2 skips the map. Both 0 and 1 enter 0x2db5da0 then 0x2424400. The vacant path at 0x242442d initializes 16 zero bytes, little-endian word 0xf6401a and nine zero bytes. The word looks like an epoch date. Other field meanings are left opaque. The store at 0x2c1d8de changes only value byte 28. False creates and retains a row. A second true leaves the row unchanged.

In the tested representation, header words are capacity, storage, head and length. Sorted 20-byte keys begin each 56-byte slot and values start at +24. At 0x24c0600 a tie moves the prefix toward a decremented head. The Rust implementation models both movement directions independently. Comparisons omit padding 20..23 and 53..55 and unused slots. Raw sequence lines show payload followed by status (0 for success), head, count and hex key plus initialized value. Every comparison checks all active rows, capacity and head, with the target storage pointer required unchanged.

89 comparisons per wrapper cover all key and gap positions for lengths 0, 4 (two heads), 7, selected positions at 63 including insertion to 64, disabled and skip cases, and a five-step sequence passing the checked state forward. Keys differ at the last byte. Rust encodes and parses the real named action for both boolean values and rejects a truncated encoding first. Internal 2 is tested separately. Three decoder-only mutations change the date immediate, flag displacement and skip comparator. The log retains both sides of each mismatch.

## Limits

Static instruction interpretation only. Reuses the arm packet's synthetic resolver and passing admission/freeze hooks, plus libc comparison and copy models (memmove slot 0x64df568 uses a snapshot). No captured binary execution. Sorted small maps with spare capacity only. Growth, conversion on the next operation at 64, tree paths, arbitrary malformed native state, upstream authorization, event recording and durable persistence remain outside this comparison. The truncated wire check is a Rust control only. No shared source or gate changes.
