# RE-015 #3921: The position row collector 0x2370ff0, and four open functions

- Issue: #3921. Component: info-api.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** One complete function equals the function that rustc 1.95.0 emits for the independently written `harness/`. Four are **not** matched and did not get closer than in earlier packets.

| Node function | End | Bytes | Result |
|---|---|---:|---|
| 0x2370ff0 | 0x23714de | 1,262 | equal outside 12 bound fields; unwind program and exception table equal; 1,218 bytes raw equal |
| 0x2a37270 | 0x2a37dbb | 2,891 | open: one store out of place, 15 fixed bytes differ (RE-015-i3921-profiled-reads-r2a-115) |
| 0x2a57250 | 0x2a58032 | 3,554 | open: two exchanged instruction pairs, 15 fixed bytes differ (RE-015-i3921-profiled-reads-r2c-115) |
| 0x2a48e80 | 0x2a4960a | 1,930 | open: 1,913 bytes built, 27 runs, unwind and exception table differ (r2c) |
| 0x2a59e90 | 0x2a5a488 | 1,528 | open: 1,535 bytes built, 32 runs, unwind and exception table differ (RE-015-i3921-profiled-reads-r2d-115) |

"Raw equal" counts bytes that agree without masking.

## Build setting that is not the established one

The harness package is compiled with **4 codegen units** instead of 16 (`units` in `cases.json`), and it contains code with no counterpart in the node: `src/fill.rs` and the 40 functions of `positions::bulk`.
**Nothing in the node supports either as a fact about its build.** They were found by a random search over amounts of such code and unit counts, and chosen because they give the node's bytes. With 8 or 16 units the
packet's harness gives 1,778 bytes. The result is sensitive to them: 30 bulk functions instead of 40, or another way of writing `fill::keep`, also failed; 50 and 60 bulk functions worked.

What they change (inference): rustc merges small units until the limit holds, so the crate's other uses of the library's tree iterator, adapters and vector growth decide whether the tree step is inlined into the collector
before or after the link-time import. That sets the order of the two copies of the loop body, and with it the order of the stores. RE-015-i3921-functions-r3d-115 had the same length, unwind program and exception
table with 8 units and no such code, and 267 fixed bytes different. The iterator source is unchanged from that packet. So the match supports the iterator chain, the row size and the owned string; it does not identify
the node's crate layout or unit count.

## Observations

- Both loops call the tree step 0x238ddb0 and the row closure 0x2c7fd80. The vector grows through 0x231e050. The cleanup releases a vector of rows (0x2315380).
- 0x231e050, 0x238ddb0 and 0x2315380 have their own registered windows, as `do_reserve_and_handle`, `btree::map::Iter::next` and the release of a vector whose elements own one string. The names bound here agree with them.
- `referents` in `records.json` gives how far each callee compares in this harness. 0x2315380 and 0x141e264 are equal. 0x238ddb0 is 548 bytes in the node and 516 here; 0x231e050 is 142 and 117. They are bound by
  address and by those registrations, not by an equal body of this harness. `_rjem_malloc`, `_rjem_sdallocx` and `_Unwind_Resume` are bound by address only.

## Unknowns

- **The row type.** Two rows of 0x90 bytes give the same bytes: the `repr(C)` stand-in in `positions.rs`, and a row with the named fields of a position reply (not kept in the packet). Field names and order are therefore not shown.
- The body of the row closure. `row` in `positions.rs` is a placeholder that never returns; 0x2c7fd80 (2,278 bytes) has its own registered window and is not reconstructed here.
- First-party names. Those in the harness are descriptive.

## Open functions

`near.py` rebuilds the three earlier harnesses unchanged and prints the differences; the output is in `offline.log`. The variants below were built during this work and are **not** kept, so these results cannot be replayed from it.

- 0x2a37270: about 60 further spellings (reader as one function, closures, `match`, `if`, `let else`, `ok()?`, `and_then`, `map_or`, the value held in a variable or with an early guard release) and 105 random inline
  attribute combinations at 4, 8 and 16 units. The best is still the recorded one-store difference; the others have more runs, most of them another length.
- 0x2a57250, 0x2a48e80: 2, 3, 4, 8 and 16 units, and about a dozen forms of the lock helper (which crate holds the helpers, inline attributes, one or two helpers). None is better. An attempt to move the pair reply into a function of its own did
  not compile and says nothing.
- 0x2a59e90: the same forms of the lock helper; the best is the recorded result.
- `-Cdebuginfo=1` changes neither 0x2a37270, 0x2a57250 nor 0x2a48e80; `-Cdebuginfo=2` makes 0x2a37270 worse.
- Code of the kind that settled 0x2370ff0 was not tried on these four.

## Replay

    python3 -B research/work-items/RE-015-i3921-functions-r4b-115/verify.py --rebuild --controls
    python3 -B research/work-items/RE-015-i3921-functions-r4b-115/near.py

`verify.py` is the unchanged script of RE-015-i3921-profiled-reads-r2a-115. `HLM_TARGET` moves the build folder. `offline.log` was made in a temporary folder with this packet and links to `artifacts/`, `tools/`, `src/` and the
three earlier packets of the shared checkout. Of the nine controls six were rejected; constant, jump table and object do not apply. `registry-shard.json` is a proposal; the registry was not changed.
