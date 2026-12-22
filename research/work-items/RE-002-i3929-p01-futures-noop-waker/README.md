# RE-002 #11389 · futures-task no-op waker clone, 3 copies (partial)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Vendored-crates part 1 (issue #11389). No gate change.

This packet registers **3 relocation-qualified windows, 30 bytes** (18 raw-equal bytes; no window is raw-equal in
full; the 4 masked bytes of each are the rip-relative vtable displacement). Owner: foundation, dependency
`vendored-crates` (futures-task).

| #115 | bytes | function | vtable | loaded by |
|---|---|---|---|---|
| 0x15b5c00 | 10 | `futures_task::noop_waker::noop_clone` | 0x64003a8 | `FutureExt::now_or_never` 0x15b5c20 |
| 0x16b3b40 | 10 | same, second copy | 0x6409100 | `FutureExt::now_or_never` 0x16b3b60 |
| 0x2b92bf0 | 10 | same, third copy | 0x644ca90 | 0x2ccd350 (not identified) |

## Source

`harness/` (MIT) polls a boxed `dyn Future` with `futures_util::FutureExt::now_or_never`, so the no-op waker is
built for real. futures-util 0.3.31 (the version table in RE-002-node115-data-objects pins it), futures-task and
futures-core 0.3.34 (the offline registry has no futures-task 0.3.31; `noop_clone` has no version-dependent code),
tikv-jemallocator 0.6.0, rustc 1.95.0, release, ThinLTO, overflow checks on, `CARGO_INCREMENTAL=0`.

## Observations (offline.log)

- `match.py` (the p01 matcher) compares the three FDEs, restricted by `packet.json` (`only`, `min_bytes` 8,
  `min_unmasked` 4: these bodies are 10 bytes with one 4-byte relocation field). All 3 qualify; each relocation
  resolves to a data object whose pointer slots name function starts (`data-equal`).
- `vtables.py` checks more than that: in #115 each vtable has slot 0 = the window itself and slots 1-3 = one
  1-byte function that is a bare `ret`, and the window ends `xor edx,edx; ret`. The compiled object vtable has
  the same layout (R_X86_64_64 slots `noop_clone`, `noop`, `noop`, `noop`).
- The vtables are referenced from .text only by the clone itself and one constructor each (0x15b5c2b, 0x16b3b6b
  inside the two `now_or_never` windows of RE-002-node115-thinlto-wave4-census, and 0x2ccd363).

## Unknowns

- The 1-byte `noop` functions 0x15b5c10, 0x16b3b50, 0x2b92c00 are not registered (below any useful floor).
- What 0x2ccd350 polls; the futures-task patch version in #115 (no panic location pins it).

## Reproduce

```sh
bash research/work-items/RE-002-i3929-p01-futures-noop-waker/regen.sh > offline.new.log
python3 tools/run_tests.py --only tests/test_i3929_p01_packets_115.py
cd research/work-items/RE-002-i3929-p01-futures-noop-waker && sha256sum -c MANIFEST.sha256
```

`regen.sh` is the exact script behind `offline.log` (paths below TMPDIR are printed as TMPDIR).
