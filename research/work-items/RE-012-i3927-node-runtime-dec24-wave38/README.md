# RE-012 #3927, dec24 wave 38: verification of a run of signed blocks (1 FDE, 1,518 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- `0x4facd10` equals [`verify_chain`](harness/src/chain.rs) of the harness outside the relocation fields, over its complete
  `.eh_frame` FDE. `tools/unwind_compare_115.py` gives `equal`.

| Function | Bytes | Tag | What it is |
| --- | ---: | --- | --- |
| `0x4facd10` | 1,518 | node-runtime | checks consecutive signed blocks from a peer |

Its only direct caller is `0x5a818ca` in `0x5a81650` (`node/src/nv_stream.rs`, open).

## Observed

- Input: a list of blocks (two `Arc`s each), the expected round of the first block and a reference that is only passed on.
  An empty list gives error `0x15`.
- Each block goes to `0x5b2b500` with the expected round, the hash of the previous block (absent for the first), a flag for the
  last block and the reference. The first error is returned, and everything accepted so far is released.
- After a block, the expected round is its own round plus one, saturating. The round is at `+0x60` of the block allocation if the
  word at `+0x28` is `0x8000000000000001`, else at `+0xb0`. The hash comes from `0x57e8d40`.
- The result is the list of accepted blocks, in order.

This rebuilds the code whose data flow is described in
[retained-batch-parent-link](../RE-017-node115-retained-batch-parent-link/) for this function.

## What the bytes required

- The next round and the hash are set together from one borrow of the block. Computing them from two borrows changes the
  first pass of the loop.
- The hash goes through a small inlined function of the block; without it the two halves are copied in the other order.
- The list type is defined in another crate that also appends to such a list (`grow_one` is called through the GOT).

## Inferred, not established

- All names, and that the word called round is one.
- The node has two copies of the release code for incoming and accepted blocks, both for the same two kinds of `Arc`. The
  harness gets two copies by giving the accepted blocks another list type. That type is a stand-in, not a finding.
- The bodies of the callees are not compared here; `0x5b2b500` and `0x57e8d40` are opaque in the harness.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands on
an FDE start or in the PLT, that referents and destinations correspond one to one, and the addresses of `_rjem_malloc`,
`_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and requires the
committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six structural
corruptions.
