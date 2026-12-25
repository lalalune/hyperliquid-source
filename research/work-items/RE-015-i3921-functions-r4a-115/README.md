# RE-015 #3921: The perpDexLimits and perpAnnotation readers matched, and three info functions still open

- Component: info-api. Issue: #3921.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** Two complete functions of the node equal functions that rustc 1.95.0 emits for the independently written harness of this packet, with the
established build settings and no extra compiler option. Two more were tried and are **not** matched, and one was not started.

| Node function | End | Bytes | Built | Result |
|---|---|---:|---:|---|
| 0x297b8c0 perpDexLimits | 0x297bb4d | 653 | 653 | equal outside 12 bound fields (606 bytes equal unmasked); unwind program and exception table equal |
| 0x297bfa0 perpAnnotation | 0x297c428 | 1,160 | 1,160 | equal outside 17 bound fields (1,092 bytes equal unmasked); unwind program and exception table equal |
| 0x2b7ca30 coin answer | 0x2b7cdad | 893 | 893 | open: two registers exchanged and one `lea` in another place, 5 runs; unwind program and exception table equal |
| 0x297bcb0 settled outcome | 0x297bf9b | 747 | 733 | open: 17 node and 12 built instructions differ |
| 0x2f17800 settled outcome info | | 2,263 | | not started, no source |

The harness is that of RE-015-i3921-functions-r3a-115, changed as described below. 0x2b7cdb0 is claimed there and not here; it needs an option that this packet does not set.

## Observations

- 0x297b8c0 (reply, DEX name, chain): the row comes from 0x446af70. An error is returned as it is. A row without limits gives an empty reply. Otherwise the reply has a
  map built by 0x2cfdc90, two integers divided by 1e6 (+0x478 and +0x488 of the row) and one integer converted without a division.
- 0x297bfa0 (reply, coin, chain): a coin longer than 100 bytes is refused and moves into the error. The name before the first colon goes to 0x446af70, the coin and the row to 0x421a8b0. The row
  asset / 10000 of the vector at chain+0x4638 is required (panic location 0x6483e08, `l1/src/dex_registry/perp_dex.rs` 29:29); the ring at that row is searched by 0x24ca3d0 and
  the value found is cloned by 0x2f04f70.
- 0x2b7ca30: see RE-015-i3921-functions-r3a-115.

## Source shape that decides the bytes

- 0x297b8c0: the two amounts share one vector conversion, and its lane order follows the order of the `phi double` instructions. That order comes from the way SROA splits
  the stack slots (seen in dumped LLVM IR, and by running `opt` on it). The optional limits made by an `#[inline(always)]` helper and returned as `Ok(limits(dex))` give the order of the
  node. The forms of the earlier packets leave the lanes exchanged.
- 0x297bfa0:
  - The name before the colon is made inside the argument list of the lookup. The slot of the lookup result is then live during the search, and the searcher keeps a slot of its own.
  - The refusal is made by a plain function of another crate, `coin_too_long`. It is inlined only at link time, which gives the store order payload, then tag.
  - One opaque span of the chain model was 10 words too long; the annotations now are at +0x4638, as in the node.
- 0x2b7ca30: the tier lookup takes the address by value. `effective` and `dex_of` have no inline hint and are in a module (codegen unit) of their own, next to the two statics.
  The last argument of the text function is an `Option<u64>`: the node passes 1 in `r8d` and the value in `r9`, and with a separate `u32` or `u8` the build has other registers and 891 bytes. A separate `u64` gives
  the same code as the option, so the type is not settled.

## Open functions

`near.py` rebuilds the harness and prints size and instruction differences; `-d` lists them.

- 0x2b7ca30: the node keeps the row index in `r13` and the row in `rbp`; the build has them the other way round. In the node `lea rdi,[rbx+0x8]` follows `mov r8d,0x1`, in the build it
  precedes it. More than a thousand generated forms of the user expression, the row lookup, the order of evaluation and the
  text call were screened; many of them compile to the same code. A helper that returns the text, to make the result
  pointer before the user is chosen, keeps the same two differences and joins two stack slots.
- 0x297bcb0: no new form was tried. The node moves the 0xb8 bytes after the first word of the record through a second stack slot before it tests for a missing record, and its refusals share
  their exits. The three devices above are the next thing to try.

## Inferences

All names. The helper functions, their place in another crate or module and their inline hints are the forms that give the bytes; other sources may give the same. The model of the
chain has only the observed offsets.

## Unknowns and limits

- Seven callees are bound to an address only by their place in the caller, because the harness has placeholders or other bodies for them: 0x446af70 (two names of the harness, `perp_dex` and
  `get_by_name`), 0x421a8b0, 0x2f04f70, 0x2cfdc90 (336 bytes built, 337 in the node), 0x42320d0 (788 built, 842 in the node), 0x635de30 (`sdallocx`) and
  0x63f0a50 (`_Unwind_Resume`). `records.json` lists the
  result of the comparison for each callee under `referents`.
- The panic location of 0x297bfa0 is compared only as a file of the program itself; the file, line and column of the harness differ from those of the node. The record keeps both.
- `other_colon_searches`, `refuse` and `other_tier` stand for further callers that keep shared functions out of line.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 and objdump:

```sh
python3 -B research/work-items/RE-015-i3921-functions-r4a-115/verify.py --rebuild --controls
python3 -B research/work-items/RE-015-i3921-functions-r4a-115/near.py
```

`verify.py` alone replays the stored bodies. The build is offline; `HLM_TARGET` moves the build folder. The harness is never linked, so `harness/jemalloc-sys` only declares the jemalloc
functions. The controls corrupt the stored body, a field, a binding, the unwind program, the exception table or a constant, or shorten the body, and each must be rejected.
`registry-shard.json` is a proposed registry shard; it is not registered.
