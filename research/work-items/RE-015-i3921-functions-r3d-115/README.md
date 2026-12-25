# RE-015 #3921: The fee schedule conversion of the userFees reply, and four open functions

- Issue: #3921. Component of the matched function: fees (see Ownership); the four open functions are info-api.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** One complete function equals the function that rustc 1.95.0 emits for the independently written harness `tables/`. Four are **not** matched.

| Node function | End | Bytes | Result |
|---|---|---:|---|
| 0x2ed6590 | 0x2ed6908 | 888 | equal outside 15 bound fields; unwind program and exception table equal; 832 bytes raw equal |
| 0x2370ff0 | 0x23714de | 1,262 | open: same length, unwind program and exception table with 8 codegen units; 7 runs, 267 fixed bytes differ |
| 0x2c80a40 | 0x2c80fb9 | 1,401 | open: 1,360 bytes built, 53 runs, frame and exception table differ |
| 0x2a37270 | 0x2a37dbb | 2,891 | open: no better than RE-015-i3921-profiled-reads-r2a-115, one store out of place, 15 fixed bytes differ |
| 0x2a57250 | 0x2a58032 | 3,554 | open: no better than RE-015-i3921-profiled-reads-r2c-115, two exchanged pairs, 15 fixed bytes differ |

"Raw equal" counts bytes that agree without masking. For 0x2370ff0, 267 bytes differ although only 13 instructions do, because equal instructions between the runs are displaced.

## Observations

- 0x2ed6590 is called from 0x297b000 through the slot 0x64e6da0. It collects 0x30-byte rows into 40-byte rows (the word at +0x20 as a float, divided by 1e6), copies 16-byte rows, and calls
  0x2ee5bc0 for the staking rows with a zero row in front. The harness bodies called at 0x2ee5bc0, 0x2ed8e80 (release of the two tier vectors) and 0x141e264 are also equal to the node (`referents` in
  `records.json`). `_rjem_malloc`, `_rjem_sdallocx` and `_Unwind_Resume` are bound by address only; this harness does not compile them for comparison.
- 0x2370ff0 calls the tree step 0x238ddb0 and the row closure 0x2c7fd80 in both of its loops. Rows are 0x90 bytes with one owned string.
- 0x2c80a40 clones the 0x90-byte outcome specification (0x2ce5f60) and makes a second full copy of the 0xa0-byte capture, from rsp+0x198 to rsp+0xf8. It reads the names from the first copy, and the fee and the deployer
  tag from the second. The success value is assembled through a 0x6f-byte copy from offset 9.
- 0x2a37270 and 0x2a57250 differ from their harnesses only on the path that does no tracking.

## Source shape that decides the bytes of 0x2ed6590 (inference)

The two tier vectors are made in a plain function of their own, and the reply is one struct expression. Written into the reply expression, the cleanup blocks are merged differently. Earlier work
(RE-012-info-staking-discount-tiers-115) stopped two bytes away. Names in the harness are descriptive, not recovered.

## Ownership

RE-004-i3913-fees-callee-owner-evidence rates 0x2ed6590 as **fees (strong)**, by the type of its argument. RE-015-node115-info-api-mapped-inventory and RE-001-node115-seven-component-closure list it under info-api, by its
only caller. The shard follows the direct evidence and proposes component `fees`. The window id keeps the prefix of this task.

## Open functions

`near.py` rebuilds the harnesses and prints the differences; its output is in `offline.log`. The variants below were built during this work and are **not** kept in the packet, so these results cannot be replayed from it.

- 0x2370ff0: the harness was built with 1 to 14 and 16 codegen units. Only 8 keeps the tree step out of line in both loops, as the node does. That is a property of this small harness, not evidence about the node build. The rest is the order in
  which the fields of a row are stored. Four other row layouts and seven other iterator chains were tried; two of the layouts had the wrong size and gave no result, and none was closer. The real row type is the next thing to establish.
- 0x2c80a40: about twenty spellings (functions, methods, moving and borrowing closures) gave 1,141 to 1,879 bytes. The borrowing closure in the harness is closest by structure. None makes the second full copy of the capture.
- 0x2a37270: about forty spellings of the lock helper and of the lookup. All either give the recorded one-store difference or another length. An edit of the compiler IR by hand, passed to `llc`, gave the node order of these
  stores when one more slot lifetime ended just before the 32-byte copy, or when that copy was split. This is a hint about the cause and no match; no source form with that effect was found.
- 0x2a57250: fifteen forms of the lock helper; the recorded difference or 3,595 bytes. That it shares its cause with 0x2a37270 is a guess from the common path.

## Unknowns

The first-party type and field names, the first words of the fee tracker beyond the offsets read here, and the four source forms above. The two outcome callees and the position row builder in `tables/` are
placeholders that never return; they are not reconstructions.

## Replay

    python3 -B research/work-items/RE-015-i3921-functions-r3d-115/verify.py --rebuild --controls
    python3 -B research/work-items/RE-015-i3921-functions-r3d-115/near.py

`verify.py` is the unchanged script of RE-015-i3921-profiled-reads-r2a-115. `HLM_TARGET` moves the build folder. For `offline.log`, `JEMALLOC_OVERRIDE` named an empty archive to skip the C build of jemalloc;
nothing is linked, and the compared functions only name its symbols. Of the nine controls seven were rejected; the jump table and object controls do not apply. `registry-shard.json` is a proposal; the registry was not changed.
