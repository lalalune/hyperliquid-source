# RE-007 #3920 · Remaining deploy-action encoders and their serde helpers

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which unregistered FDEs does the identity-batch-4 harness already
reproduce? 33 complete FDEs (10,901 bytes) match outside relocation fields.
None is raw-equal. Results are in [records.json](records.json).

- First-party, 6 FDEs, 5,117 bytes: `Hip3DeployAction` encoders `0x2bc8a50`
  (785), `0x2edf260` (1,815) and `0x44a5080` (2,280), the
  `max_n_users_with_positions` field writer `0x44f7850`, and two drops of the
  address-keyed association, `0x26aab90` and `0x4e4f3b0`.
- Library, 27 FDEs, 5,784 bytes: `rmp-serde`, `serde_json` and `serde_core`
  generics. They are registered as `vendored-crates` dependencies and do not
  count as first-party code.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) on Linux x86-64.
- Proof of change: [Full comparisons](records.json) with every relocation destination resolved.
- Runtime logs: [Static comparison and reconstructed Rust only](offline.log). No node execution.

```sh
python3 -B research/work-items/RE-007-node115-dex-registry-identity-batch-5/verify.py
```

The verifier uses the harness, bounds and relocation checks of
RE-007-node115-dex-registry-identity-batch-4 with two builds. It rejects 372
corruptions. Each library helper must be called by a matched `dex-registry`
encoder, or by a helper here that is; the callers are listed per record.

## Limits

Equal code does not identify a generic's type arguments. `equal_instantiations`
gives how many harness instantiations share the body, up to 18. The choice of
`Assoc<H160, [u8; 2]>` for the two drops comes from their callers, the `as`/`mes`
encoders. Other FDEs that match harness library code but have no demonstrated
`dex-registry` caller were left unregistered. The `identity` gate stays false.
