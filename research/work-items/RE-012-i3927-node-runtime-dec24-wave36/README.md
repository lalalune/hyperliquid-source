# RE-012 #3927, dec24 wave 36: difference of two maps (2 FDEs, 2,879 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- Both functions equal compiled functions of [the harness](harness/src/changes.rs) outside the relocation fields, over
  their complete `.eh_frame` FDEs, in one build. `tools/unwind_compare_115.py` gives `equal`
  for `0x5a32270` and `padding` for `0x5b9b0f0`: only the alignment bytes at the end of the unwind record differ.

| Function | Bytes | Tag | What it is |
| --- | ---: | --- | --- |
| `0x5a32270` | 1,313 | node-runtime | compares the two values of one key |
| `0x5b9b0f0` | 1,566 | node-runtime, `rust-alloc` | `Vec::from_iter` over the differences |

`0x5b9b0f0` is called by `0x4d56400`, whose only direct caller is the alert on validator to signer changes `0x5a70660`
([wave 35](../RE-012-i3927-node-runtime-dec24-wave35/)). This settles what that packet left open.

## Observed

- The iterator takes the keys of the first map, then those of the second. A key of both maps is compared twice; `0x4d56400`
  later removes the second row.
- For each key both values are looked up: binary search in the ring (`0x57f6540`) or a walk down the tree. Each is
  copied into an optional value of 21 bytes.
- The row (key, both optional values; 62 bytes) is kept only if the two optional values differ. A key that is in one map
  only is a difference.

## What the bytes required

- The key is copied before the lookups (`|&k|`), and the row is built before it is kept or left out (`then_some`).
- The loop over the chained keys was inlined into the list code before the link step, and the step of the map iterator during
  it. So the chained iterator and the list share a codegen unit, and the map and the closure are in others.
- The harness gets that grouping with 8 units and [other users](harness/src/refs.rs) of the same two generic parts. They have no
  counterpart in the node that is known; the node's crate is far larger. No compiler decision is forced by a flag.

## Inferred, not established

- All names. The bodies of the callees are not compared here.
- That `0x5a32270` serves only this list: its four direct calls are all in `0x5b9b0f0`, but it is generic code.

## Checks

`verify.py` checks the target digest, the complete FDEs, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of `_rjem_sdallocx`
and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and requires the committed
bodies. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six structural corruptions
for each function.
