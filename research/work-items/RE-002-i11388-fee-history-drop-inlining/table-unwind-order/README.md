# RE-002 #11388 · Exception ownership between fee-history lookup and storage

Linux x86-64 node #115, EVM RPC / storage, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 89df23d4ac8895ac5c4833c5959f2e13c7e24b18. MIT.

## Reproduce

From root first replay [the paired Rust build](../table-bundle-clone/README.md).
Python 3.12.3, Capstone 5.0.7 x86-64 detail, pyelftools 0.33. Static only.

```sh
d=research/work-items/RE-002-i11388-fee-history-drop-inlining/table-unwind-order
python3 "$d/check.py" >work/order-new
cmp work/order-new "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: [Offline replay](offline.log) verifies three FDE headers and
their PC-relative LSDA pointers, 15 call-site rows and 14 selected call
routes. Each table rejects truncation and a structurally valid landing
pad substitution. The initial decoder counted the type-table base as
the end of the section. Four trailing zero bytes follow that base here.

Proof of change: The catalogue already qualifies the three code bodies.
This comparison follows exception data beyond those bodies. The Rust
probe's .gcc_except_table.duplicate matches 40/40 bytes at ELF VA
0x2108b8 with no masks despite different store scheduling in .text.
Call-site selection uses the return PC minus one.

* If the allocation error calls in clone 0x232ae70 unwind, the first
  has no local pad, the second drops stack offset 0, and the third
  drops +40 then 0 via 0x22fc9b0. See [clone bytes](../table-bundle-clone/offline.log).
* Lookup 0x2a06530 has no local cleanup for the clone call. Both indirect
  calls after construction route to 0x2a066e9. This pad drops the whole
  temporary at rsp+144 via 0x29e4c10, the same pointer and callee as the
  normal miss path, then resumes at the shared unwind helper.
* At 0x29e4c10 an unwind from the first slow release cleans records +40
  then +80 via 0x29f5570. The second cleans only +80. In all three
  frames the observed secondary cleanup calls route to action 1 and
  a call through 0x64df4c0, consistent with panic in cleanup.

Runtime logs: [Static target and controls](offline.log) and the paired
[build comparison](../table-bundle-clone/offline.log). No captured execution.

## Limits

These are conditional routes. No claim that allocation failure actually
unwinds, that the store type is unique or that the fork is reproduced.
No new code registration or gate. Next trace caller 0x2a201c9 and its
post-transfer cleanup in the fee-history poll.
