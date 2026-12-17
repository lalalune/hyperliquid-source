# RE-004 · #3913 · Fee schedule update

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Rust](src/lib.rs) with the published `tikv-jemallocator` 0.6.0. Static only.

## Evidence

Change types: non-ui

Proof of change: one complete first-party FDE.

| ELF VA | Bytes | Result |
| --- | ---: | --- |
| `0x3c18a80..0x3c193c5` | 2,373 | 2,221/2,221 bytes outside 38 relocations equal, 2,231 raw equal |

Every relocation is bound to its linked destination, and the exception table is equal. Two
builds gave the same body, and flipping the low bit of any target byte made the comparison
fail. [records.json](records.json) has the target body, digests and bindings; the `.hex`
file is the Rust body after ThinLTO and before linking.

## Observations

- The function clones the stored 0xb0-byte schedule, replaces each field that the 0xc8-byte
  request supplies, and calls the validator at 0x36a1c20 on the whole result.
- If the validator returns true, the old schedule is dropped and the new one is stored. The
  result tag is 0x1a2. Otherwise the new schedule is dropped, the stored one is unchanged and
  the tag is 0xa1.
- So a request is checked together with the fields it leaves out, and is applied in full or
  not at all.
- The call sites and the single validator call are those of the
  [validator route packet](../RE-004-node115-fee-validator-route-115/README.md).

## Inference and limits

- The validator is not reconstructed here. [check.rs](src/check.rs) is a stand-in with
  our own rules, and the tests use those. With the stand-in in the same module as its
  caller, registers differed.
- The clone and the replacements are written as one block expression. Of the forms tried,
  only this one matched the cleanup code.
- These details were removed one at a time, and each removal broke the match: moving the
  request apart before the first replacement, the one-field wrappers `Weights` and
  `Stake`, the field-by-field copy of `Rates`, and the second map users `set_weight` and
  `remove_weight`. Builds with 16, 32, 64 and 128 codegen units all matched.
- Field names, the meaning of each number and the type names are inferred. The offsets
  in the layout test come from the target's accesses.
- `Failure` lists the tag seen here. `First` and `Last` only fix the tag range, size and
  alignment, so that success is 0x1a2.
- The unit count, ThinLTO, jemalloc, the inline attributes and the second users in
  `roots.rs` and `lib.rs` are reproduction conditions. They do not describe the original
  source or build.
- Callees are relocations, and our copies are not claimed to match them. No component gate
  changes.

## Reproduce

Cargo needs the locked packages in its cache. The rebuilt program is not run.

```
python3 research/work-items/RE-004-node115-set-fee-schedule/verify.py
cargo +1.95.0 test --locked --manifest-path research/work-items/RE-004-node115-set-fee-schedule/Cargo.toml
python3 -m unittest tests.test_set_fee_schedule_115
```
