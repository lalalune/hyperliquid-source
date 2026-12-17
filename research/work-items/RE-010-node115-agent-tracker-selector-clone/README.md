# RE-010 #3914: the selector `0x5a6bfb0` gives `0x548ce30` a fresh layout-A box whose AgentTracker holds `0x55ea030`'s per-map results for the selector's own box `+0x3af0`

- Component ID: `l1-shared` (issue #3914). This continues `RE-010-node115-agent-tracker-restore-link`, which
  left open "whether a JSON-restored A box is later passed to `0x548ce30`". It covers the selector side: what
  the layout-A argument of `0x548ce30` holds, in terms of the selector's `rdi`.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: base `fa3c1d496d`. No reference source is used.
- Claim status: static observations of the target bytes. The paths are decoded by the shared
  `tools/x86_115.py` decoder and walked with the restore-link engine (`Flow`/`walk`). The engine is imported from
  `../RE-010-node115-agent-tracker-restore-link/verify.py`, pinned by SHA-256 `99663a9d…`. The CFG census and
  the reaching definitions use capstone. "Clone" is an inferred label for the five per-map callees. Nothing is
  executed.
- Scope included:
  - the selector head `0x5a6c01b..0x5a6c0aa`;
  - in `0x55ea030`: the entry, the five per-map calls and the tracker image (`0x55ed62b..0x55edaa8`), the output
    copy (`0x55f1fd8..0x55f2045`), and a CFG census of the whole function;
  - the zero-length arm of the first per-map callee `0x4ed0f70`;
  - the direct callers of `0x55ea030` and `0x548ce30`, and the callers of the selector slot `0x64e7440`;
  - ten exact FDE extents and three slots.
- Scope excluded:
  - the bodies of the per-map callees, beyond their extents and that one arm;
  - the other fields of `0x55ea030`'s output, and its context argument (`rdx`, built by `0x57c42d0`);
  - which box the pollers pass as `rdi` (see "Results and limitations");
  - execution.

## Question

Relative to the selector's `rdi`, which AgentTracker words does the layout-A argument of `0x548ce30` carry?

## Reproduce

```sh
python3 research/work-items/RE-010-node115-agent-tracker-selector-clone/verify.py
```

`verify.py` checks the digest, the FDE extents, the slots and the engine digest. It walks five paths, builds the
`0x55ea030` CFG, derives the census, the reaching definitions and the callers, and compares them with its
claims and with `facts.json`. It then reruns the analysis under fifteen one-byte patches; two of them must break
the "receives" check. It takes about 15 s (capstone and numpy).

## Evidence

All addresses are VAs. Every conditional branch on a walked path has a stated outcome. The tracker is 45 words
(0x168 bytes, five 0x48-byte maps).

1. Selector head (`0x5a6c01b..0x5a6c0aa`).
   - The only branch is the allocation null check `0x5a6c06b`, which falls through. `rbx = rdi` (`0x5a6c020`).
   - `0x55ea030` is called at `0x5a6c058` with `rdi = rsp+0x1240`, `rsi` = the selector's `rdi` and
     `rdx = rsp+0x2b0`, which `0x57c42d0` builds at `0x5a6c040`.
   - A 0x42c8-byte block is allocated (`0x5a6c062`). memcpy fills it from `rsp+0x1240` (`0x5a6c08b`), and the
     walk checks all 2,137 words.
   - `rsp+0x1240` is then overwritten with the 0xb70-byte setter result (`0x5a6c0a1`). `0x548ce30` receives
     `rdi` = the new block and `rsi = rsp+0x1240`.
   - Apart from `0x16928b0`, `0x57c42d0` and `0x55ea030` and the two memcpy calls, no call on the walk gets a
     pointer into `rsp+0x1240..+0x5508` in an argument register.
   - So the A argument is a fresh byte copy of `0x55ea030`'s output, and its `+0x3af0..+0x3c58` are that
     output's words.
   - `0x55ea030` and `0x548ce30` each have one direct caller (`0x5a6c058`, `0x5a6c0aa`). The slot `0x64e7440`
     (RELATIVE to `0x5a6bfb0`) is called only at `0x2aec3ef` (in `0x2aeaef0`) and `0x2cb7a0f` (in `0x2cb6500`).
2. `0x55ea030` entry (`0x55ea09b..0x55ea100`, branch `0x55ea0e6` taken).
   - `rdi` goes to `r13` (`0x55ea0a1`) and then to `[rsp+0x5b8]` (`0x55ea0f8`).
   - `rsi` goes to `r15` (`0x55ea09e`) and then to `[rsp+8]` (`0x55ea29f`).
   - Each slot has that single writer in the function, and no instruction takes its address.
   - The only reaching definitions are `r13 = rdi` at `0x55ea0f8` and `r15 = rsi` at `0x55ea29f`.
3. Per-map calls (`0x55ed62b..0x55edaa8`, straight line).
   - `rbx = [rsp+8]`, which is `rsi` (`0x55ed62b`). `rbp` is memcpy: its only reaching definition,
     `0x55ece5f`, loads the GLOB_DAT slot `0x64df508`.
   - Four memcpy calls first move the old contents out: `+0x22a0` to `+0x3de0`, `+0x5c0` to `+0x5920`,
     `+0x1350` to `+0x5ca8` and `+0xd80` to `+0x6058`.
   - The walk names each call's nine result words at its `rdi`. It then shows that the image
     `rsp+0x1350..+0x14b8` holds exactly those words, in field order. After the first per-map call, the walk
     calls only the five per-map callees, so no other call receives a pointer into the image or into a staging
     buffer.
   - No walk in this packet stores a frame address, so no stored word can point into the A' copy, the image or
     a staging buffer, and no call can reach them by reference through the walk's memory.

   | call | callee (exact FDE) | `rsi` | result at | image slot |
   | --- | --- | --- | --- | --- |
   | `0x55ed7d5` | `0x4ed0f70..0x4ed118c` | `rsi+0x3af0` | `rsp+0x50` | `rsp+0x1350` |
   | `0x55ed7e9` | `0x4ed16e0..0x4ed1899` | `rsi+0x3b38` | `rsp+0x22a0`, via `+0xa10` | `rsp+0x1398` |
   | `0x55ed84d` | `0x4ed0bd0..0x4ed0d99` | `rsi+0x3b80` | `rsp+0x22a0`, via `+0x5c0` | `rsp+0x13e0` |
   | `0x55ed8b1` | `0x4ed25d0..0x4ed2789` | `rsi+0x3bc8` | `rsp+0x22a0`, via `+0xd80` | `rsp+0x1428` |
   | `0x55ed915` | `0x4ed1ca0..0x4ed1e59` | `rsi+0x3c10` | `rsp+0x22a0` | `rsp+0x1470` |

4. Output copy (`0x55f1fd8..0x55f2045`, straight line).
   - `memcpy(r14+0x3af0, rsp+0x1350, 0x168)` at `0x55f2043`. `rbx` is memcpy (only definition `0x55f1fe8`).
   - The only reaching definitions of `r14` at `0x55f202f` are `mov r14, [rsp+0x5b8]` (`0x55eeac1`, `0x55eeb0f`),
     so the destination is the caller's `rdi + 0x3af0`.
   - The word after the field (`+0x3c58`) is not written by this copy.
5. From the image to the copy.
   - 2,670 instructions lie on some CFG path from `0x55edaa8` to `0x55f202f`; the function has no indirect jump.
   - None of them stores to `rsp+0x1350..+0x14b8` or takes an address inside it, and no register copies `rsp`.
   - All 11 memcpy calls among them have a resolved target. One writes a stack destination (`rsp+0x22a0`,
     0x88 bytes), which misses the image; the others write through non-stack pointers.
   - The stack addresses passed out on these paths are at most `rsp+0xd80` below the image (0x5d0 bytes short
     of it) and at least `rsp+0x1700` above it.
   - `facts.json` lists all 100 references to the image anywhere in the function.
6. Shape of a per-map callee: the arm of `0x4ed0f70` taken when `[rsi+0x10]` is zero (`0x4ed0f7e..0x4ed1023`,
   branch `0x4ed0fe2` falls through). It writes all nine words at `rdi`:
   - `{0, 8, 0}` at `+0..+0x18`;
   - the four words that `0x4ecf350` (called at `0x4ed0fc0` with `rdi = rsp+8`, `rsi = rsi+0x18`) leaves at
     `rsp+8..+0x28`, at `+0x18..+0x38`;
   - `rsi+0x38..+0x48`, copied to `+0x38..+0x48`.

   It leaves `rdi+0x48` alone and returns `rdi`. Inference: this is the shape of an index-map clone, with an
   empty entries vector (capacity 0, dangling pointer 8, length 0), a cloned index table and copied hasher
   keys. The other arm and the other four callees are not walked.

Controls (`facts.json`): fifteen one-byte patches each break at least one claim:
- in the selector: the `rsi` register, the context pointer and the box copy source;
- in `0x55ea030`: both save slots, the reload, the first and last map arguments, the first image store, the
  output field offset, and the copy source and size;
- in `0x4ed0f70`: the copy of the hasher keys;
- the receive check (each must break "receives"): the selector's two copies of `rsp+0x1240` called through the
  slot `0x64df510` instead of memcpy (`0x5a6c07f`), and a map-1 staging word loaded with `lea` instead of
  `mov` (`0x55ed7ef`), which stores the frame address `rsp+0x22e0`.

## Results and limitations

- Traced: for each map `k` (0..4), the selector box's `+0x3af0+0x48k` goes to callee `k`, then to `0x55ea030`'s
  output at `+0x3af0+0x48k`, then to the fresh A box allocated at `0x5a6c062`, which is `0x548ce30`'s `rdi`.
  Combined with `RE-010-node115-agent-tracker-restore-link` (A `+0x3af0` to B `+0x4660` in `0x548ce30`), the
  layout-B box's tracker holds the five per-map results computed from the selector box's tracker. It is not the
  selector box's own words.
- Assumptions:
  - Callees return normally, preserve `rbx`, `rbp` and `r12..r15`, and write only inside the objects their
    pointer arguments designate.
  - Each per-map callee writes its nine result words at `rdi`. This is observed only for `0x4ed0f70`'s
    zero-length arm (Evidence 6).
  - Landing pads do not rejoin normal code, and the allocator slot returns a fresh block.
  - Receipt is checked over argument registers and over the words the walks store. Memory that callees
    write is not modelled.
- Not shown:
  - what the per-map callees compute (the clone label is inferred);
  - which box the pollers pass as the selector's `rdi`.
- No component gate is requested. All four `l1-shared` gates stay false.

Next question: is the selector box the JSON-restored layout-A box? Leads, observed but not packaged here:
- The poller loads `rbp = [rsp+0xab0]` (`0x2cb77a4`), which is word `+0x380` of `0x2cbbbe0`'s output.
- On its Ready path, `0x2cbbbe0` copies `0x2cc1120`'s 0x3b8-byte result to its own output (`0x2cbc502`,
  `0x2cbc551`).
- `0x2cc1120` stores `[rsp+0x20]` at output `+0x380` (`0x2cc294e`). The only reaching store is `0x2cc16ae`.
- That store writes `r15`, which comes from `[self+0x20]` (`0x2cc1651`) or `[rsp+0x760]` (`0x2cc6f86`).
- `self+0x20`'s only explicit writer is `0x2cc12a0`. Its `rbx` is defined by loads of `self+0xe0` at
  `0x2cc2bbd` and `0x2cc35d6`, among others.

## Corrections

Review of `9fcbf4d04a` (finding 4, S1): the receive check had no positive control, so a copy of `verify.py`
whose `pointers_into` was disabled still passed. "receives" is now a separate check. It also requires that no
walk stores a frame address and that the per-map walk calls only the five per-map callees after the first one.
Two controls must break it. A scratch copy with `pointers_into` disabled, or with the frame-address record
disabled, now fails a control.
