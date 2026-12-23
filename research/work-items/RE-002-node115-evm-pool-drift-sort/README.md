# RE-002: stable drift sort of the EVM pool trim rows at 0x3dfa9e0

- Component ID: evm (rust-core dependency code)
- Target: artifacts/node/115/hl-node, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Issue: #3929
- Claim status: observation (code bytes outside relocation fields)
- Scope: one FDE extent, `0x3dfa9e0..0x3dfb7ff`, 3,615 bytes. No linking or whole-ELF claim. No progress gate is requested.

This is `core::slice::sort::stable::drift::sort` for the 384-byte row, the one function that
[RE-001-node115-evm-pool-trim-order](../RE-001-node115-evm-pool-trim-order/) left open. All 3,583 bytes outside eight
relocation fields are equal, the unwind record is equal, and all eight operands bind: four calls to quicksort
`0x42db960` and four `memcpy`.

## What decided the bytes

- `sort.rs` of the parent packet is used unchanged. Its key is `(Reverse(nonce), tip)`.
- The key `Reverse((nonce, Reverse(tip)))` gives the same order and the same length, but 57 bytes differ (stack slots
  and one compare operand order). 125 driver and unit combinations with that key never closed the difference.
- `merge` must be inlined into `drift::sort`. In the parent harness it stays a separate 1,016-byte function and the
  body is 2,472 B. `harness/drivers.rs` adds other users of the row, with 3 codegen units. The drivers were found by
  random search; they are not claimed to exist in the node.

The same build also reproduces quicksort `0x42db960` (3,827 B) and insertion sort `0x4374920` (1,850 B), so one source
explains all three. Those two windows stay with the parent packet.

## Reproduce

Static only; nothing captured or built is run. First build the crates of RE-001-node115-evm-pool-queue with its
`build.sh`, which writes `work/evm-pool-queue/first` and `second`.

    p=research/work-items/RE-002-node115-evm-pool-drift-sort
    bash $p/build.sh "$w/a" work/evm-pool-queue/first
    python3 -B $p/match.py "$w/a" | diff - $p/offline.log
    python3 -B $p/register.py

Builds against `first` and `second` gave the same comparison output. `match.py` is that of
RE-002-node115-hyper-client-objects and rejects a changed byte, a shifted extent and an omitted field.

## Limits

- In this build `median3_rec` is 907 B (node 968 B) and `driftsort_main` is 253 B (node 263 B). Both are matched
  separately elsewhere, but not by this build, so the unit partition of the node is not recovered.
- Row field names and the driver functions are inferred.
