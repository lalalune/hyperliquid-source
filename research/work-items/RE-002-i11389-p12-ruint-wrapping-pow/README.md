# RE-002 #11389 · ruint 1.20.1 Uint<256, 4>::wrapping_pow (two #115 copies)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Dependency code (vendored-crates: ruint), registered under `evm` because its only callers are the revm
`EXP` handlers. Static comparison only. No gate change. Worker vendored-crates-p12.

## Result

2 complete `.eh_frame` `.text` FDEs (1,310 bytes) are byte-identical to one compiled body of ruint 1.20.1
`Uint<256, 4>::wrapping_pow`. The body has no relocations, so every byte is compared (1,310 of 1,310 equal).

| #115 FDE | Bytes | Raw-equal | Caller |
| --- | ---: | ---: | --- |
| 0x29fcfb0 | 655 | 655 | 0x298f7b1 in the `EXP` handler 0x298f6a0 (opcode table 0x6441210) |
| 0x43bec00 | 655 | 655 | 0x432d2de in the registered `EXP` handler 0x432d1d0 |

No other FDE of #115 has these 655 bytes.

## Harness

`harness/` is the harness of [RE-002-i11389-revm-foldhash-journal](../RE-002-i11389-revm-foldhash-journal/)
with one change: `ruint = "=1.20.1"` instead of `=1.18.0` in `lib_revm/Cargo.toml`
(`cargo update -p ruint --precise 1.20.1`; the committed `Cargo.lock` is the exact graph).

Observation: the source of `wrapping_pow` differs between releases in ways that show in the bytes.
1.19.0 shifts the exponent with `exp >>= 1`; 1.20.0 and 1.20.1 use `exp = exp.wrapping_shr(1)`;
1.21.0 (yanked) and 1.21.1 first test `is_small_power_of_two()`. #115 has no power-of-two test.
Inference: the ruint that revm uses in #115 is 1.20.x. 1.20.0 was not built in this harness.
`RE-002-node115-data-objects/versions.tsv` lists ruint panic locations fitting 1.18.0 and 1.21.1; that
survey did not include 1.20.x.

## Controls

- The same census over a build of the unchanged foldhash-journal harness (ruint 1.18.0): the closest
  `wrapping_pow` body is 705 bytes, so neither target qualifies.
- Two independent builds give the same body; `--rebuild` finds it in a fresh build.
- `tests/test_dep_p12_ruint_wrapping_pow_115.py`: a one-bit change in the body and a one-byte shift of each
  target window are refused, and a moved extent fails `check`.

## Reproduce

    sh research/work-items/RE-002-i11389-p12-ruint-wrapping-pow/build.sh OUT1
    sh research/work-items/RE-002-i11389-p12-ruint-wrapping-pow/build.sh OUT2
    python3 research/work-items/RE-002-i11389-p12-ruint-wrapping-pow/census.py --generate OUT1/x86_64-unknown-linux-gnu/release/deps OUT2/x86_64-unknown-linux-gnu/release/deps
    python3 research/work-items/RE-002-i11389-p12-ruint-wrapping-pow/census.py

`offline.log` holds every command and output behind the numbers above (build output trimmed to the
`Finished` line). MIT licence for the harness and scripts; `REVM-INTERPRETER-LICENSE-MIT` is revm's
licence; ruint is MIT-licensed (its crate ships no licence file).
