# RE-001 node #115: clean-room Rust `Liner::push` (`0x50e4180`, 1,351 B)

Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Summary

- **Function**: `0x50e4180..0x50e46c7` (`1,351 B`, first-party `foundation`), `base::Liner::push` instantiated for `(NaiveDateTime, &(&'static str, Hash, Range, Option<Status>))`.
- **Clean-room build**: `#![forbid(unsafe_code)]` Rust 1.95.0 (`opt-level=3`, `overflow-checks=true`, `lto="thin"`, `codegen-units=5`), 100% repo-vendored crates (`0` `registry+` / `source =` entries in `harness/Cargo.lock`), verified offline with an empty `CARGO_HOME`.
- **Exact match**: `0` non-relocation byte diffs (`1,351/1,351 B`), exact `.eh_frame` CFI (`cfi=True`), exact LSDA (`lsda=True`), exact augmentation (`aug=True`), `27/27` audited ELF relocation placements -> `1,351/1,351 B` raw-equal in `placed.bin` (with compiled `rebuilt.bin` + 27 relocations preserved in `prior_candidate`).

## Reproduction (pure Python stdlib, static only)

```sh
(cd research/work-items/RE-001-node115-agy-foundation-line-push-50e4180 && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-001-node115-agy-foundation-line-push-50e4180/verify.py --rebuild --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests/test_agy_foundation_line_push_50e4180_115.py
```
