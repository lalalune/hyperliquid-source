# RE-010 · Hard-link replacement helper in node #115

- Component ID: `l1-shared` (issue #3914)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation for the bytes and call targets, inference for helper names
- Addresses are linked virtual addresses. The binary was read as data and never executed.

## Question and result

Which Rust produces the `l1/src/utils.rs:121:5` helper at `0x38d7f20`? The
[source](harness/src/main.rs) reproduces the complete FDE
`0x38d7f20..0x38d80f7`: 471 bytes, relocation qualified, 399 of 399
non-relocation bytes equal and 401 of 471 equal before masking. The whole body
is not raw equal. The mask is 18 four-byte fields from the compiler object.

## Observations

1. `std::fs::metadata` is read for both paths. If both succeed and `dev` and
   `ino` agree, the function returns `Ok(())`.
2. If either lookup fails, the error is converted to `anyhow::Error`, dropped,
   and the function carries on. A missing source is therefore reported by the
   hard-link step, not by the lookup.
3. `utils_hard_link_and_replace/{}` is formatted with a generated `String` and
   passed to a helper that returns the temporary path.
4. `std::fs::hard_link(src, temporary)`, then a helper on `dst`, then a helper
   on `(temporary, dst)` that takes the caller location. Each error is returned.
   The temporary link is not removed on failure in this function.

This settles the two words left open in
[RE-001-node115-utils-two-word-fastpath](../RE-001-node115-utils-two-word-fastpath/README.md):
they come from `MetadataExt::dev` and `MetadataExt::ino`.

Every masked call is resolved in the target and must reach the expected
function. The standard-library targets are `0x5c9c810` (`metadata`), `0x5c9cce0`
(`hard_link`) and `0x141e3a0` (`format_inner`). The format template and the
source path, line and column are read back too.

## Reproduce

`rustc 1.95.0`, edition 2021, optimization level 3, overflow checks, ThinLTO and
default codegen units. Dependencies are locked in `harness/Cargo.lock`. Run from
the repository root, after `cargo fetch` for the harness.

```sh
python3 research/work-items/RE-010-node115-l1-shared-hard-link-byte-match/verify.py
python3 research/work-items/RE-010-node115-l1-shared-hard-link-byte-match/verify.py --rebuild
python3 -m unittest -v tests.test_l1_shared_hard_link_byte_match_115
(cd research/work-items/RE-010-node115-l1-shared-hard-link-byte-match && sha256sum -c MANIFEST.sha256)
```

Six controls must fail: a changed target digest, a changed opcode, a missing
relocation, an extended body, a wrong FDE end and a swapped helper. Output is in
[validation.txt](validation.txt).

## Limits

The four helpers at `0x1501360`, `0x1502f90`, `0x15020f0` and `0x1502da0` are
stand-ins in `harness/base`. Their signatures follow from this caller. Their
names and bodies are not recovered, so "create parent" and "rename" are guesses
from position. Several spellings of the same-file check compile to the same
bytes, and the `anyhow` version is not established. Unwind tables are not
compared. The `l1-shared` identity gate stays false.
