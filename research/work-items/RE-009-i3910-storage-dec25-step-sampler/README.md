# RE-009 #3910 / #3927: step sampler with a u64 key (1 FDE, 2,129 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Not registered.** [RE-012-i3927-node-runtime-dec25-wave2](../RE-012-i3927-node-runtime-dec25-wave2/) reached main first with the same
  function, so its window counts and this one adds no coverage. The shard file `fp-storage-3910-dec25-step-sampler.json` holds the window of
  [the upload check](../RE-009-i3910-storage-dec25-upload-check/) instead. This packet is a second, separately written source for the same bytes.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- `0x5b298d0` equals compiled Rust outside the relocation fields, over its complete `.eh_frame` FDE.
  `tools/unwind_compare_115.py` gives `equal`. Tag: node-runtime, first-party (location `node/src/group_and_seq_sampler.rs:169:10`).

[RE-001-node115-group-sampler-gates](../RE-001-node115-group-sampler-gates/) described this body by static analysis, without a
code match. Its pair order `(count, key)` and its two gates agree with the source here.

## Observed

1. The time since `*start` is taken as `f64` seconds (0 if it is infinite) and `*start` is set to now.
2. The observer of the key is looked up or made, and records the time (location line 169).
3. If the UTC cadence at state `+0x20` is not due, the function returns.
4. Every observer is grouped by its date (`+0x240`) into a temporary map of `(count, key)` rows.
5. With three dates or more, the dates are collected into a vector, which is freed at once. With two or more, and at least six
   minutes after midnight UTC, the same is done again through the same function (`0x5b70cf0`).
6. The temporary map is consumed row by row and freed.

## What the bytes required

| Source form | Effect |
| --- | --- |
| The map's iterator is a struct around the two layouts, not the enum itself | the iterator tag is computed after the two selects of `BTreeMap::iter` (500 of 500 instructions; 498 with the bare enum) |
| One `keys()` on the map, used by both collections | both call one `from_iter`; two closures at the call sites give two instances, which `verify.py` rejects |
| The iterator's `next` without an inline hint | with the hint the function matches only in part |
| `or_make`: `or_insert_with` without an inline hint | the call to `0x4da5d60` stays a call |
| 8 codegen units, two unrelated functions in `pad.rs` | see below |

**Build condition.** The split of the node crate into codegen units decides which callees are inlined before the link. `pad.rs`
only shifts that split: without it, the unit counts 4 to 10 and 12 did not match. With other amounts of filler, 9, 10, 11 and 13 units also
gave the match. The real crate gets its split from its other code, so neither the unit count nor the filler says anything about it.

## Inferred, not established

- All names, and the types that are not visible in the code. `Observer` and `Cadence` are layout stand-ins with placeholder bodies.
  The text built for a new observer is a placeholder too; it lies in a callee that is not compared.
- What the collected dates and the rows are for. The compiled function uses neither. The fold in step 6 is an assumption taken from the
  sister function for the other key type; it leaves no code here.
- The callees are not compared here. `verify.py` checks that each referent has one destination, that calls go to function starts, and the
  nine known addresses.

## Open

- `0x5b2a130` (2,353 B), the same function for a one-byte key. The harness builds it at the right size, but 558 of its 564
  instructions agree at best, and it is **not** registered. The open part is the fold over the rows.

## Checks

`offline.log` is the output of `python3 verify.py --rebuild --self-test`: two offline builds with an empty `CARGO_HOME`, then the controls.
The lock file has no registry entry.

Registered elsewhere: `0x5b298d0` by `node115-nr-dec25-w2-5b298d0`. Another packet put the same function on main first, so this packet keeps its evidence without a window.
