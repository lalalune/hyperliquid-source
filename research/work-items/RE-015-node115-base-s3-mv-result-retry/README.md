# RE-015 #3906: base shell `aws s3 mv` 0x154a8a0 (343 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Window: `0x154a8a0..0x154a9f7`, one complete `.eh_frame` FDE. Component: foundation.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling, ThinLTO, 256 codegen units.
  rustc is called directly; anyhow 1.0.86 and shlex 1.3.0 come from `src/*/vendor`. No Cargo.lock, no registry crate.

## Question

[RE-015-node115-base-s3-mv](../RE-015-node115-base-s3-mv/README.md) reached the right length with 14 differing bytes: the four stores that
build the object given to the retry loop had another order. What source gives the order of #115?

## Result

| Window | Bytes | Raw equal | Relocation fields | Other differences |
|---|---:|---:|---:|---:|
| `0x154a8a0` | 343/343 | 297 | 12 (48 B) | 0 |

The body is unlinked. The destination of every relocation field was read from #115 and checked; it is not placed.
`wait_inner` `0x1535fd0` (1,614 B, registered by RE-009-i3910-storage-dec24-shell-files) comes out of the same build equal
outside relocations.

## Observations

- The function returns `Ok(())` when `0x154abf0` gives `None`. Otherwise it joins `aws s3 mv <src> <dst>` with shlex, converts a quote
  error, and calls the retry loop `0x1561970` with the label `shell::wait_retry` and no explicit delays.
- The joined string and the object given to the loop share the stack slot at `rsp+0x10`.

## Inferences from the build controls

- The retry helper takes the `Result` of `Shell::new` and applies `?` itself. If the caller unwraps it, the string and the `Shell` are
  alive together and get two slots (346 B). If the helper uses `match`, the stores keep the order of the earlier candidate.
- The call is one expression. With the `Shell` result bound by its own statement the word array dies earlier and the slots change (334 B).
- `Shell::new` with or without `#[inline]` gives the same body here.

## Not established

All names are inferred. `aws_profile`, `second_retry`, `main.rs`, `build_mode`, `word` and `mv` are stand-ins that keep functions out of line.
Other spellings can give the same code. No gate changes.

## Registry

The row `node115-foundation-shell-s3-mv-154a8a0` in `research/byte-windows/fp-foundation.json` keeps its id and now uses this rebuild.

## Reproduce

    p=research/work-items/RE-015-node115-base-s3-mv-result-retry
    python3 -B $p/verify.py --self-test --rebuild        (about a minute)
    python3 -B tools/run_tests.py --only tests/test_foundation_base_s3_mv_result_retry_115.py

`--self-test` rejects 8 one-bit changes and one shifted relocation, and checks E8/E9 destinations and the FDE extent.
`--rebuild` makes two builds under an empty `CARGO_HOME`, requires identical output, and requires that three source controls do not
match. `offline.log` is one run. The harness and the checks are those of
[RE-009-i3910-storage-dec24-shell-files](../RE-009-i3910-storage-dec24-shell-files/README.md) plus the retry loop.
