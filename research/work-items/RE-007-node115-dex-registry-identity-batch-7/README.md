# RE-007 #3920 · `Hip3StarState` encoders and the association writers

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what source gives the remaining `as`/`mes` encoders and the loops that
write HIP-3 associations? 29 complete FDEs (19,129 bytes) match outside
relocation fields. None is raw-equal. Results are in [records.json](records.json).

- First-party, 9 FDEs, 7,110 bytes: six `Hip3StarState` encoders and three
  writers of an association.
- Library, 20 FDEs, 12,019 bytes: `rmp-serde` and `serde_core` generics that
  take an association. They are registered as `vendored-crates` dependencies and
  do not count as first-party code.

## Findings

- The `as`/`mes` record is `Hip3StarState`. The JSON option reader `0x22a7da0`
  passes that name (`0x60d39c`) with the field table `as`, `mes` (`0x644d608`).
- An `as` value is an optional `Hip3ApprovedUserState`. `0x22aa770` is the one
  function that refers to both that name (`0x60d3b3`) and the field table `r`,
  `b` (`0x644d628`). `0x2bc5410` writes the two flags and omits false ones.
  Identity-batch-4 used `[u8; 2]` for this value; its bodies do not depend on it.
- `0x227d5c0`, registered as a closure of `try_for_each`, has the code of
  `serialize_element` for a pair of references. Its existing window is unchanged.

`src/dex-registry` now has both types. The harness test compares their
MessagePack bytes, in array and map mode, with the matched serde source.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) on Linux x86-64.
- Proof of change: [Full comparisons](records.json) with every relocation destination resolved.
- Runtime logs: [Static comparison and reconstructed Rust only](offline.log). No node execution.

```sh
python3 -B research/work-items/RE-007-node115-dex-registry-identity-batch-7/verify.py
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-007-node115-dex-registry-identity-batch-7/harness/Cargo.toml
```

The verifier makes two builds and rejects 332 corruptions. It uses the
relocation checks of identity-batch-4 and the caller index of identity-batch-5.
Every library function must be reached from a matched `dex-registry` encoder.

## Limits

- Equal code does not identify a generic's type arguments.
  `equal_instantiations` counts the harness instantiations that share a body.
- `Assoc`, `Buckets` and `Unsized` are stand-in names. The last two are second
  users of shared generics: they reproduce which functions stay private to a
  codegen unit, and do not claim that the node has those types.
- The meaning of `as`, `mes`, `r` and `b` is not established.
- The encoder of `Hip3ApprovedUserState` itself (`0x2bc5410`, `0x2bc5140`,
  `0x2bc5690`) and the MessagePack `as` loop `0x224b690` do not match yet.
- Other FDEs that the harness reproduces but that have no demonstrated
  `dex-registry` caller are not registered. The `identity` gate stays false.
