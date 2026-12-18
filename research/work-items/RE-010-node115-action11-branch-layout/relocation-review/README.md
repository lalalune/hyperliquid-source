# RE-010 · #3924 · Residual wrapper replay

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ac8cc8bcb8a9142e340730a7837ec01d9be359bf`.
The captured node was read only. Rust tests used the independently
authored central action 90 root and its synthetic admission inputs.

The report comparisons failed after the LLVM module suffixes of two
references changed together. The [replay](replay.log) records each
source and target hash, relocation-field VA, resolved destination and
residual. For each field, add the signed little-endian displacement to
the VA immediately after its four bytes. Both builds reach the same
IndexMap hash FDE at 0x4717440 and the location at 0x6493b30. RELATIVE
entry 0xc61c8 supplies its pointer to 0x449ca9, a file name ending in
`indexmap/src/map.rs` with location 762:26.

| Packet and copy | Target | Hash / location offsets | Residual |
| --- | --- | --- | --- |
| Action 11 timed | 0x54f56c0 | +1095 / +2157 | 19 |
| Action 11 recording | 0x552bfd0 | +1095 / +2157 | 19 |
| Central 90 baseline | 0x2c15b40 | +209 / +1163 | 5 |
| Central 90 tail-dup-0 | 0x2c15b40 | +209 / +1163 | 6 |

Action 11 has the same archived records and fresh symbol pairs as the
[wave 6 packet](../../RE-010-node115-timed-recording-wrappers-wave6/README.md).
It reuses the same report check. The [central outcome packet](../../RE-010-node115-central-outcome-deploy-tail-dup/README.md)
has a separate profile schema. Its two relocation symbols must keep
their entire prefix and share a single decimal u64 module ID across
both profiles. The BTreeMap module stays literal and distinct. The
verifier requires exact archived JSON after restoring these suffixes.
The body and disassembly checks are unchanged.

A changed role, split or colliding module, malformed suffix, shifted
field, changed destination, altered residual or registration bit fails
the controls. Both negative comparisons remain unregistered. The cause
of the numbering change and the original branch layouts remain open.

From the repository root with the locked dependencies cached

```sh
export CARGO_NET_OFFLINE=true
python3 -B research/work-items/RE-010-node115-action11-branch-layout/verify.py
python3 -B research/work-items/RE-010-node115-central-outcome-deploy-tail-dup/verify.py
python3 -B -m unittest -v tests.test_action_dispatch_action11_branch_layout_115 \
  tests.test_action_dispatch_central_outcome_deploy_115
```
