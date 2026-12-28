# RE-001 · #3914 · Which collection does 0x2bb48c0 read?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`. Static research for
l1-shared. The [inventory](../RE-001-node115-l1-shared-binary-inventory/undecided.tsv)
leaves this 2,515-byte body undecided. The new evidence separates the user
receiver from the reserve collection and follows both into the next call.

## Evidence

[offline.log](offline.log) preserves the original row, FDEs, raw instructions,
comparisons and controls. All addresses are ELF VAs with exclusive ends.
The digest fixes the section offsets. Subtract 0x1000 for .text file offsets.
The replay checks the FDE PC and range after looking up each header entry.
It finds one E8/E9 candidate in .text targeting the entry 0x2bb48c0, a decoded
call at 0x2762116, and no .rela.dyn RELATIVE slot to the start.

Let Q be incoming RDX of 0x2761fe0, C its local RSP+0x10 passed as RDX,
and S the local RSP of 0x2bb48c0. Offsets below are hexadecimal.

| Source | At 0x2762116 | Use by 0x2bb48c0 |
|---|---|---|
| Q+38 pointer if nonzero, else RAX from 0x276209a | RSI | saved S+48, reloaded as RSI at 0x2bb4b28 and 0x2bb4d98 |
| Q+28 via R14 | C+20 | R13 then R15, collection base |
| Q+30 via R15 | C+30 | S+18 then S+68, eight-byte search key |
| pointer at Q+20 advanced by 10 | C+28 | S+38, distinct from collection |

The fallback passes the wrapper's original RSI and a 20-byte copy from
Q+4c. Its RIP-relative slot 0x64e6498 resolves to 0x369a210. The nonzero
path at 0x2762064 skips that call. The retry edge through 0x2bb4dd8
restores R13 from R15 before returning to 0x2bb49f0.

* Tree case at 0x2bb4c66 when word zero equals 1<<63. Null root at +8
  misses. Otherwise 0x35bf460 takes root, height (+10) and key pointer.
  It compares unsigned qwords starting at node+0x798 (initial index -1,
  displacement 0x7a0), with count at +0x7f2 and children at +0x7f8.
  A hit yields node + 176 × slot. Eleven such values end at 0x798.
* Ring case at 0x2bb4cc0. 0x4556410 searches qword keys with stride 184.
  A set low result bit or unsigned index >= length (+18) misses. Otherwise
  add head (+10), subtract capacity (+0) once if the sum reaches capacity,
  and use buffer (+8) + 184 × physical index + 8. Equality wraps to zero.
* Both misses reach 0x2bb4dd0 (tag 3, byte 12). Both hits read qwords
  +18 and +20 of the value at 0x2bb4d01. On the path to 0x2bb4da2
  the outgoing record at S+68 gets the same key at +0 and R15 at +10.
  The callee keeps RSI in R12. For nonzero amount it loads that pointer
  into R13 and repeats both searches with the same strides. Its NEG/JNO
  at 0x2bb991e selects the ring except for the same signed minimum.

## Inference and limits

The [matched capped change](../RE-001-node115-bole-capped-change-2bb98a0/)
and [maximum helper](../RE-001-node115-bole-max-amount/) support naming
RSI the user state and C+20 the token-keyed BOLE reserve map. The
[related attempts](../RE-001-node115-bole-three-attempts-with-caps/)
provide a Rust layout reference. These names are inferred. The search
helpers alone cannot distinguish callers or decide exchange versus
l1-shared ownership. No direct source location established. Next check
the producer of Q+28 for an independently typed field.

## Reproduce

From repository root on macOS with Python 3.12.14 and Capstone 5.0.7 installed.

```sh
P=research/work-items/RE-001-i3914-115-2bb48c0
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
set -o pipefail
python3 -I "$P/replay.py" | diff -u "$P/offline.log" -
```

Four decoded-operand controls change the collection source, tree stride,
length boundary and forwarded register individually. All four fail the
witness check. The log includes only focused slices, with intervening
arithmetic omitted. No indirect caller census, runtime, Rust body, binary
comparison window, normalization, helper closure or gate credit. The
before and after records compare static evidence only.

The [earlier caller analysis](../RE-010-i3919-lending-attempt-callers/README.md)
already established the wrapper and its account lookup. The inner searches,
retry and forwarding inside 0x2bb48c0 are the additional findings here.
