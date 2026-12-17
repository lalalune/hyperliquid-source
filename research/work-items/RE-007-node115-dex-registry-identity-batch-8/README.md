# RE-007 #3920 · association loops and their pair writers

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what source gives the MessagePack loops that write HIP-3
associations, including the `as` loop `0x224b690` that identity-batch-7 left
open? 14 complete FDEs (12,767 bytes) match outside relocation fields. None is
raw-equal. Results are in [records.json](records.json).

- First-party, 3 FDEs, 654 bytes: the writers of the `sub_deployers`
  association in three codec copies.
  `RE-001-node115-upper-twins-7` registered `0x3c6f4e0` and `0x4da9950` first,
  so this packet registers 12 of its 14 comparisons (12,331 bytes).
- Library, 11 FDEs, 12,113 bytes: `rmp-serde` and `serde_core` generics that
  take an association, including the `as` loop of `Hip3StarState` in three
  copies (`0x224b690`, `0x4141c40`, `0x52c3df0`). They are registered as
  `vendored-crates` dependencies and do not count as first-party code.

## Findings

- The association iterator declares its ring variant before its tree variant.
  With the order reversed, `0x224b690` differs only in branch layout and the
  end test, which the target repeats in each arm of the ring walk.
  The wave-20 `rmp-serde-a` packet had already used this order.
- `0x224b690` needs `next` written with an early return (`r.next()?`); its copy
  `0x4141c40` needs the `map` form. These compile to the same behavior, so they
  do not show which form the node's source has.

`src/dex-registry` is unchanged: these loops add no new field or type.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) on Linux x86-64.
- Proof of change: [Full comparisons](records.json) with every relocation destination resolved.
- Runtime logs: [Static comparison and reconstructed Rust only](offline.log). No node execution.

```sh
python3 -B research/work-items/RE-007-node115-dex-registry-identity-batch-8/verify.py
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-007-node115-dex-registry-identity-batch-8/harness/Cargo.toml
```

The verifier makes three builds and rejects 208 corruptions. Every function must
be reached from a matched `dex-registry` encoder, directly or through library
helpers of batches 5 to 8.

Two fixes to earlier verifiers came with this packet:

- Identity-batch-4 did not recognize crate names with a hyphen when it removed
  the checkout prefix of a panic location, so `rmp-serde` paths never compared
  equal. The path inside the crate, the line and the column are still compared.
- Identity-batch-5 stored callers from the live registry, so registering
  batch 7 made its replay report a stale record. A replay now needs every
  recorded caller to be present and ignores callers added later.

## Limits

- Equal code does not identify a generic's type arguments.
- `Assoc`, `Buckets` and `Unsized` are stand-in names, as in identity-batch-7.
- The `mes` loop `0x2204860` (1,131 bytes) does not match yet. The closest build
  has the right length and differs in how two integers are passed to one helper.
- The encoder of `Hip3ApprovedUserState` (`0x2bc5410`, `0x2bc5140`, `0x2bc5690`)
  does not match yet. The `identity` gate stays false.
