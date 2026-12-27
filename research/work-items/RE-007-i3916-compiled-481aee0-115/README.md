# RE-007 #3916 · Which map does the last seed at 0x481aee0 read?

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3a2ab957b183a2955a8848616ff36a956d078d9c, checked against
8bf9867cbffe32a5f335b85e251438a00fc1a71a. Static data and call evidence.

The [inventory](../RE-007-node115-risk-function-inventory/recount.tsv)
already identifies Oracle. The [two earlier visitors](../RE-007-risk-oracle-sequence/)
model the last map with a composite key. The [borrowed field comparison](../RE-009-i3923-risk-oracle-mpcg-l1map-115/)
could also fit an 8 + 40 row, and [element tests](../RE-007-i3916-clearinghouse-elements-115/)
cover a different reader. Here the third byte reader's last seed joins
the named mpcg arm through the **same table address**, and the downstream
writer independently selects a **16 + 32** row split.

## Observations

All coordinates are ELF VAs, ends exclusive. FDE 0x12ccc84 covers
[0x481aee0,0x481ba27), 2,887 bytes. At 0x4a8970e the parent 0x4a88230
passes a pair at rsp+0x4a0 with count zero. RELATIVE at 0x6499a48
selects `struct Oracle with 9 elements`. The first byte goes to 0x58933c0.
The following sites are static paths. An unsigned byte fails the initial
sequence expectation, so this is no demonstration of successful binary input.

| Position | Byte call | Terminal visitor | Table | Named decoder | Key | Output |
|---|---|---|---|---|---|---|
| 5 | 481b451 | 5891c80 | 64b1ef0 | 4c05040 | lmpe | 240 |
| 6 | 481b50a | 589b7c0 | 64b1ff0 | 49b2670 | psro | 272 |
| 7 | 481b5e3 | 5896a70 | 64b1730 | 48b2f20 | pmpo | 304 |
| 8 | 481b684 | 5896a70 | 64b1730 | 48b2f20 | pmep | 336 |
| 9 | 481b719 | 589e420 | 64b2710 | 4a9e410 | mpcg | 368 |

Addresses in the table are hex, positions and offsets decimal. Each named
decoder is anchored by the adjacent duplicate branch's key. Its byte-slice
error visitor and the sequence's u8 visitor load the same table. All four
+24 relocations resolve to 0x5941c70, which formats the same 29 bytes.
Among permutations of these five positions, formatter equality admits
120/120 and table address equality admits 2/120. The latter distinguishes
three positions. The price pair uses the stores through rsp+0x210 and
rsp+0x10 and the [writer](../RE-001-node115-oracle-writers/) key loads at
0x5180cbf and 0x5180ce5 for ordering. Table identity is local evidence,
with no assumption of globally unique Rust types.

At 0x481b719 the seed 0x4e17290 either returns absence (tag zero,
payload sentinel 0x8000000000000001) or visits a byte at 0x589e420
after a checked count increment. The latter writes error tag one.
The non-error continuation selects [0,8,0,0] for absence and writes
four words at +0x170 through +0x188. The adjacent guard begins at +0x190.

## Independent row evidence

* The named mpcg branch at 0x4a88b88 and the positional call at
  0x4a8aa42 select 0x4a9e410. Map 0x597a950 and sequence 0x59cd530
  (via pair 0x49d6db0) both reach 0x478ba90 then 0x49eff30 and use
  builder 0x4dac4b0. The enclosing err_dur_guard also calls 0x49eff30.
* At 0x5180d04 the writer advances by 0x170. Helper 0x520d3d0 names
  mpcg and calls 0x5299f70. Its contiguous arm keeps the current
  row in R13. At 0x529a144 it computes the next row in RAX as R13 + 48
  and saves RAX at rsp+0xd8. RBX points at R13 + 16. On the direct tuple
  path 0x529a272 copies R13 to RDX. At 0x532106e the tuple helper moves
  RDX to RSI and tail-calls 0x50bc550. That serializer loads ReferenceOracleKey and tags
  p and s. The p arm reads a word at +8 and selects Spot, Mark or
  ExternalPerp using byte +1. The s helper selects nativePx or usdtUsdcPx.
  The value call at 0x529a340 passes rbx to 0x4d9ca80, also used at
  0x5180b1d. Its keys are err_duration, first_err_time and last_err_time.

This supports the composite key and guard model for this copy. The 8 + 40
surrogate cannot explain the value pointer or key accesses. Private type
aliases, validity constraints, other iterator arms and full helper closure
remain open. No Rust build, masks, relocation placement, nonrelocation
equality or whole-ELF claim. No gate change. Next question is which
inlining context produces this visitor's 0x378 stack allocation.

## Offline replay

From the repository root with Python 3.12.14, Capstone 5.0.7 and
pyelftools 0.33. Only the pinned ELF is read as target input.

```sh
p=research/work-items/RE-007-i3916-compiled-481aee0-115
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -I "$p/replay.py" baseline | cmp - "$p/baseline.log"
python3 -I "$p/replay.py" | cmp - "$p/offline.log"
```

Logs contain FDE body hashes and selected raw instructions, with no
normalization. Four single-bit displacement controls change the stride,
value offset, key literal or table reference in memory. All fail their
local checks, as does exchanging pmep and mpcg. The price swap passes
the table-only check as expected. No captured code runs.
