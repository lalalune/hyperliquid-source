# RE-010 #3919 · Trading cancellation through the position reader and event drain

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2014a59d0c9c9b36d5c2e21766adff8f8faa6645. MIT.

Which trading paths under the global handlers reach per-user cancellation,
and what reaches event processing? The supplied lalalune #3919 checklist
remains applicable on this base. The byte catalogue has none of these
three trading entries or three drains as matched windows. The seed
catalogue has no reference-address candidates. Issue metadata was supplied
offline, with no hosting query. No change to gates or registry.

## Observations

Each row gives two incoming direct call sites, the trading FDE, the single
and loop cancellation sites, their shared destination and the event drain.
All numbers in this table are hexadecimal ELF VAs. The first incoming
edge is from the global family, the second from another caller.

| Global call | Other call | Trading [start,end) | Single | Loop | Cancel | Drain |
|---|---|---|---|---|---|---|
|54d3f7a|523d8a1|5570660..5571e6f|55709b0|5570d4d|58f49a0|593b2f0|
|54d9c3a|523e901|5571e70..557367a|55721cf|5572582|58f43e0|593a7a0|
|2bf7276|262ae09|2c300a0..2c3190e|2c303ff|2c307b2|23e33b0|2419810|

* The single slice starts on the equality-to-one path at 0x55708d3,
  0x55720f7 or 0x2c30327. It uses the saved ID and borrowed user pointer.
* One loop iteration starts at 0x5570bec, 0x5572421 or 0x2c30651.
  Checked unsigned multiply by 10000 and addition of the loop index
  precede the position read. Calls 0x5570c29, 0x557245e and 0x2c3068e
  use the same RELATIVE slot 0x64e7b48 → 0x42051d0. Arguments are
  rsp+0x4f0, rsp+0x770, computed ID, rsp+0x490. Only a nonzero
  dword at result+0 AND a nonzero qword at +16 skip to the increment.
  Otherwise the caller copies 16+4 user bytes to stack before cancellation.
* ID / 10000 indexes 512-byte rows through exchange+0x4638 (first)
  or +0x3ac8 (others), with count eight bytes later. ID % 10000
  indexes 288-byte books via row+8, count at +16. The 0x156 temporary
  drop at 0x42320d0 lies between those bounds checks.
* SysV register order is book, user pointer, 1, exchange, empty vector
  (0,8,0) by address, 13. The three cancel+0x218 calls reach
  0x58e36c0, 0x58e2a80 and 0x23ce3e0 respectively. At 0x58f4b77
  the low reason byte is reloaded for forwarding. The caller transfers
  the three vector words into distinct storage, reusing the copied
  user slot in the loop. The drain receives that address, quotient and
  exchange, resets the header to (0,8,0) and computes end = ptr + 696*len
  before branching on empty. Even an empty vector reaches this call.

## Inference and scope

[Position reader](../RE-007-risk-netting-position/README.md) and
[borrowed cancellation](../RE-006-i3915-borrowed-user-cancel/README.md)
plus [third copy](../RE-006-node115-user-cancel-third-copy/README.md)
already cover those implementations. The earlier sweep uses reason 12.
The new result connects the trading callers' reason 13 and position
predicate to those implementations and follows the event header into
each consumer. Field tests are literal, without assigning an enum name
or inferring economic effects. The two incoming edges per body are
verified by decoding from enclosing FDE starts, without claiming exhaustiveness.

## Evidence

Change types: non-ui

Test results: From the repository root with work/index/node-115-fde.tsv
present, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc
1.95.0 (59807616e). The replay invokes rustc +1.95.0 --edition=2021
-O on model.rs and runs only that independent Rust model.

```sh
P=research/work-items/RE-010-node115-i3919-b
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/replay.py" > work/i3919b.replay
diff -u "$P/offline.log" work/i3919b.replay
```

Proof of change: 17 cases per family agree with static evaluation of decoded
instructions. Each of six independent in-memory reason changes from 13
to 12 breaks three single or six loop comparisons. No normalization,
source-byte matching or candidate registration.

Runtime logs: offline.log lists incoming edges, calls and controls. Common
vectors printed once give loop bit, ID or base, index, two position fields,
row count, book count and synthetic event length. Outputs give row and
book byte offsets, key mode, flag, reason, drain index, byte span and empty
bit, or the first taken exit. make doctor completed. make verify passed
artifact and import checks but timed out in verify_packets.py after 110s.
No repository-wide success claimed.

Limits: Static slices assume saved inputs, supply position fields and
a synthetic cancel output, and treat the error drop as returning. The
evaluator stops at arithmetic or bounds branches, skip, or the drain's
first length branch. It does not run lookup, unlink, event effects,
cleanup, upstream selection or complete iterations. Some boundary rows
are synthetic and may be unreachable from well-formed state. No captured
execution, whole-function identity or complete exchange behavior claim.
