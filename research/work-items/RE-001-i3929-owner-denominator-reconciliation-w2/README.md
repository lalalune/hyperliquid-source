# RE-001 · Node #115 23-Component Owner & Denominator Reconciliation (Slice 2)

Issue `#3929` (and related `#11362`): live binary-grounded owner and denominator reconciliation across all **135,313 `.eh_frame` FDEs** (`82,661,417` `.text` FDE bytes) and all **23 first-party components** of Linux x86-64 **hl-node #115**.

- **Target artifact:** `artifacts/node/115/hl-node` (`105,896,032` bytes)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Audited baseline:** live `main` at `3dd38d5200` against `RE-001-node115-function-owners/owners.tsv.gz` (`e78dd1f76b`), `research/progress.json` (`71/92` gates; `serialization` and `constants` at `4/4`), `research/components.json`, `research/catalogue/byte-coverage.json`, and sharded `research/byte-windows.json`.
- **Gate effect:** none. This packet reconciles live ownership, denominators, drift, and the `#11362` sysroot ordering rule without flipping any gate or inventing any unreviewed denominator.

## 1. Global FDE Partition (All 135,313 `.eh_frame` FDEs / 82,661,417 B)

Compared to the `e78dd1f76b` owner-table snapshot, **`+12,398` previously open FDEs** now have live aligned comparison windows (**`133,619 / 135,313`**, **`98.75%`**), leaving **`1,694` open FDEs (`5,331,208 B`)**:

| Owner bucket | Total FDEs | Total bytes | Covered live | Open live | Open live bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| `first_party_components` (23 components) | 28,162 | 32,286,242 | 27,106 | 1,056 | 3,956,544 |
| `vendored_crates` | 58,401 | 25,825,330 | 58,150 | 251 | 663,675 |
| `rust_sysroot` | 34,055 | 15,961,701 | 33,894 | 161 | 331,621 |
| `native_libraries` | 12,338 | 7,072,217 | 12,338 | 0 | 0 |
| `unknown` | 2,357 | 1,515,927 | 2,131 | 226 | 379,368 |
| **Total** | **135,313** | **82,661,417** | **133,619** | **1,694** | **5,331,208** |

By `owners.tsv.gz` evidence class:

| Evidence class | Total FDEs | Covered live | Newly covered vs `e78dd1f76b` | Open live | Open live bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| `proved` | 109,032 | 108,904 | +913 | 128 | 819,746 |
| `lead` | 23,924 | 22,584 | +9,727 | 1,340 | 4,132,094 |
| `unknown` | 2,357 | 2,131 | +1,758 | 226 | 379,368 |

## 2. `#11362` Sysroot Trait-Impl Ordering Audit (`core < alloc < std`)

After `RE-001-node115-function-owners/labels.py` was updated for `core < alloc`, auditing all live dependency-tagged windows against strict `core < alloc < std` ordering (keeping `drop_in_place` in `core` and non-sysroot impls with their defining crate) identifies **`4` residual windows (`640 B`)** still assigned to `sysroot:core` instead of `sysroot:std`:

| VA | Size (B) | Registry tag | `labels.py` | Strict `core < alloc < std` | Symbol path |
| --- | ---: | --- | --- | --- | --- |
| `0x5c82410` | 5 | `rust-core` | `sysroot:core` | `sysroot:std` | `<std::sys::backtrace::_print_fmt::{closure#1}::{closure#0} as core::ops::function::FnOnce<...>>::call_once::{shim:vtable#0}` |
| `0x5c82440` | 13 | `rust-core` | `sysroot:core` | `sysroot:std` | `<<std::backtrace::Backtrace>::create::{closure#0} as core::ops::function::FnOnce<...>>::call_once::{shim:vtable#0}` |
| `0x5c824e0` | 5 | `rust-core` | `sysroot:core` | `sysroot:std` | `<std::sys::backtrace::_print_fmt::{closure#1} as core::ops::function::FnOnce<...>>::call_once::{shim:vtable#0}` |
| `0x5ca6880` | 617 | `rust-core` | `sysroot:core` | `sysroot:std` | `<&std::sys::process::unix::unix::ExitStatus as core::fmt::Debug>::fmt` |

## 3. 23-Component Denominator & Registry Reconciliation

- **Accepted gates (`research/progress.json`):** **`71 / 92`** (`23/23` mapped, `23/23` built, `23/23` behavior, `2/23` identity: `serialization` and `constants`).
- **Declared `total_function_windows` (`18 / 23`):** `serialization` (192), `storage` (135), `transport` (243), `consensus` (803), `node-runtime` (866), `abci` (2,392), `action-wire` (4,616), `action-dispatch` (767), `exchange` (1,337), `fees` (420), `vaults` (235), `bridge` (340), `evm` (646), `staking` (709), `dex-registry` (584), `info-api` (736), `evm-rpc` (192), `constants` (58).
- **Narrowed by dedicated function/owned inventory packet, `total_function_windows` still `null` (`4 / 23`):** `foundation`, `orderbook`, `risk`, `l1-shared`.
- **Open `null` denominator (`1 / 23`):** `assets`.
- **Extent mismatches (`53` total):** `46` first-party (`orderbook` 17, `assets` 8, `foundation` 6, `evm` 3, `node-runtime` 3, `risk` 2, `abci` 1, `action-dispatch` 1, `action-wire` 1, `consensus` 1, `dex-registry` 1, `info-api` 1, `l1-shared` 1) and `7` dependency (`rust-core` 3, `rust-alloc` 2, `vendored-crates` 2).
- **Invalid `identity=true` without denominator:** `0 / 23`.

Full per-component reconciliation (gates, `progress.json` counts vs live `byte-coverage.json` drift, proved/lead open counts and bytes, extent mismatches, and uncited inventory packets) is preserved in [per-component.tsv](per-component.tsv) and [reconciliation.json](reconciliation.json).

## 4. Controls and Limits

1. Duplicate-key-safe JSON parsing (`_unique_object` hook) and SHA-256 verification of `artifacts/node/115/hl-node`.
2. **6 / 6 fail-closed negative corruption controls** (`reconcile.py --self-test` and `tests/test_i3929_owner_denominator_reconciliation_w2_115.py`): rejects wrong target SHA-256, FDE conservation mismatch, missing component, `identity=true` without a declared denominator, `progress.json` body counts exceeding `total_function_windows`, and inverted sysroot ordering (`alloc::vec::Vec::drop -> core`).
3. **Limits:** `owners.tsv.gz` attribution classes (`proved` vs `lead`) inherit the rules and known caveats of `RE-001-node115-function-owners` (pinned to `e78dd1f76b`). Per-component `total_function_windows` values for the remaining 5 null components must still be reviewed and set by each component's closure packet; this packet reports the reconciliation without claiming gate closure.

## Offline Replay

```bash
p=research/work-items/RE-001-i3929-owner-denominator-reconciliation-w2
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/reconcile.py" --self-test
python3 -m unittest -v tests/test_i3929_owner_denominator_reconciliation_w2_115.py
```

Raw replay output is preserved in [offline.log](offline.log).
