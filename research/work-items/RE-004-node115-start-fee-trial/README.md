# RE-004 · #3913 · Start of a fee trial

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Rust](src/lib.rs) over the published `indexmap` 2.10.0 and `chrono` 0.4.38. Static only.

## Evidence

Change types: non-ui

Proof of change: one complete first-party FDE.

| ELF VA | Bytes | Result |
| --- | ---: | --- |
| `0x3c18390..0x3c18a7e` | 1,774 | 1,702/1,702 bytes outside 18 relocations equal, 1,709 raw equal |

Every relocation is bound to its linked destination. The five referenced constants
and the place of the date panic are compared by value. Two builds gave the same body,
and every one-bit change to the target body failed. [records.json](records.json) has
the target body, digests and bindings; the `.hex` file is the Rust body after ThinLTO
and before linking.

## Observations

The [fee-trial gate packet](../RE-004-node115-fee-trial-gate-115/README.md) describes the
order of the checks, the tags and the stored value. This body agrees with it. New here:

- No direct call reaches the function. Three sites call it through slot 0x64e50b8.
- The helper 0x1506a00 and the inlined 14-day addition panic at `date/mod.rs` 1909:38.
  In chrono 0.4.38 that is the addition of a `TimeDelta`, not of `Days`.
- The converter's error is copied once, straight to the result. The result slot is
  16-byte aligned. The [staking](../RE-008-node115-staking-identity-batch-2/README.md) and
  [EVM](../RE-011-node115-evm-identity-batch-2/README.md) packets found the same size
  and alignment for this error.

## Inference and limits

- `parse` stands in for the converter 0x36a5540. It keeps that function's string
  order and length limit, but not its number parser or its error payloads.
- The new state is computed in a module of its own. As a separate compilation unit it
  is inlined by ThinLTO only. Inlined earlier, the error copy and the end-date check
  compiled differently in every form tried.
- `state` copies the current rates field by field. A plain copy left a branch where the
  target selects the end date.
- `Failure` lists the tags seen here. `First` and `Last` only fix the tag range, size and
  alignment, so that success is 0x1a2.
- The `#[inline]` key hash, the second map user `remove`, sixteen units and ThinLTO are
  reproduction conditions. Like the points above, they do not describe the original source
  or build.
- Callees are relocations here, and our copies are not claimed to match them. Names are
  inferred. No component gate changes.

## Reproduce

Cargo needs the locked packages in its cache. The rebuilt program is not run.

```
python3 research/work-items/RE-004-node115-start-fee-trial/verify.py
cargo +1.95.0 test --locked --manifest-path research/work-items/RE-004-node115-start-fee-trial/Cargo.toml
python3 -m unittest tests.test_start_fee_trial_115
```
