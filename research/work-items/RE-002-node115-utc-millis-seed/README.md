# RE-002 (#11390) - millisecond counter seed (Utc::now)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

The complete `.eh_frame` FDE 0x150bf10 (191 bytes) is equal to the
`fn() -> AtomicU64` initializer of a `LazyLock<AtomicU64>` compiled with
rustc 1.95.0 (ThinLTO, one codegen unit) and chrono 0.4.41, outside its one
relocation field (187 raw-equal bytes). The source form that gives these bytes
is `Utc::now().naive_utc().and_utc().timestamp_millis().max(0) as u64`; seven
other spellings of the same value give 181 or 189 bytes (`offline.log`).
The masked call goes through GOT slot 0x64e0990, whose relative relocation
points at 0x1629690, the chrono `Utc::now` window already registered in
`research/byte-windows/dep-vendored-crates-01.json`; `census.py` checks both.

## Observations, inferences, unknowns

- Observed: 0x150bf10 has no direct callers. Its only reference is the
  pointer at 0x64efcf0 (filled by a relative relocation), the initial value of
  the LazyLock data that 0x15064f0 reads after checking the std `Once` state.
  0x15064f0 is a counter: `fetch_add(1)`, current milliseconds, and when the
  counter has fallen more than 300000 ms behind, `fetch_max(now)` and a new
  `fetch_add(1)`.
- Inferred: first-party code (the neighbouring windows 0x1500880..0x150d9b0 are
  first-party `foundation`, `storage`, `transport` and `abci` code), so the
  window is registered as `foundation` without a dependency tag. The exact
  first-party spelling is not known; `NaiveDateTime::timestamp_millis`
  (deprecated, same body) is equally possible.
- Unknown: 0x15064f0 itself (531 bytes) is not reproduced (499 or 515 bytes so
  far) and is not registered here.

## Reproduce

    build.sh A; build.sh B       (two clean output directories)
    python3 census.py --write A B
    python3 census.py
    python3 tools/run_tests.py --only tests/test_utc_millis_seed_115.py
