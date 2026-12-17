# RE-006 i3915 — TWAP start event stores

Orderbook, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision a770992b3022f050c978fbf99501812b58c651d6.

## Reproduce from root

```bash
set -e
d=research/work-items/RE-006-node115-twap-advance-source/start-stores
bash "$d/run.sh" work/start-stores
for f in {narrow,wide}.{log,json,hex}; do diff -u "$d/$f" "work/start-stores/$f"; done
sha256sum --quiet -c "$d/MANIFEST.sha256"
```

## Evidence

Change types: non-ui

Proof of change: start-local had 564 equal bytes and 64 residual differences
per caller. Moving the timestamp expression before detail and user before
status in the Rust initializer yields the observed user, status, id and
timestamp stores at +0x157..+0x1a0. Using typed time directly in the exploratory
wide build produced 668 bytes. Retain the earlier byte-copy snapshot.
The source evaluation order is a hypothesis. Machine store order is observed.

Runtime logs: narrow.log, wide.log, tests.log. Offline rustc 1.95.0 -O edition
2021 with each cfg, two identical objects each, no captured execution.
Test results: three tests per layout including growth, handoff, frozen dates
and 2,097,152 calendar controls each. All 661 one-bit mutations per target
rejected. The checker now compares every instruction, including all stores.
Use ordinary Python with assertions enabled.

ELF VAs [0x5a10870,0x5a10b05) and [0x5a10b10,0x5a10da5) are complete
first-party FDEs. Each has 626/661 equal positions raw, 621/621 outside
ten four-byte object relocations. All call sites, encodings and target
destinations checked. JSON and compiler-only hex at offset zero are proposed
for controller registration as relocation-only matches. No registry edits.
Local helper forwarding functions retain unresolved implementations.
Growth, memcpy, panic and unwind remain dependencies. No linked identity,
unwind table match or component gate. Next join the wide writer to start.
