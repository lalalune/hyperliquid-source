# RE-001 Node #115: BOLE Reserve View and User Max Summary (`0x2f0f3b0`, `0x2c61630`)

Clean-room Rust (`rustc 1.95.0`, edition 2024, `#![forbid(unsafe_code)]`, zero external crates)
reconstructions of two unregistered functions from
`research/work-items/RE-001-node115-info-api-binary-inventory/open.tsv` (tracking issue `#3921`),
compared offline against read-only `artifacts/node/115/hl-node`
(SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
The captured binary is never executed.

## Scope & Results (Before -> After)

| Function | #115 FDE Interval | Bytes | Before | After Non-Reloc Match | Relocations | `.eh_frame` Unwind | LSDA |
| --- | --- | ---: | --- | ---: | ---: | --- | --- |
| `bole_reserve_view` | `0x2f0f3b0..0x2f0f93a` | 1,418 | Unregistered (`0 / 1,418`) | `1,282 / 1,282` (`0` fixed diffs) | `34 / 34` (`136 B`, all verified) | `equal` (`diffs=[]`) | None in both |
| `bole_user_max` | `0x2c61630..0x2c619a9` | 889 | Unregistered (`0 / 889`) | `853 / 853` (`0` fixed diffs) | `9 / 9` (`36 B`, all verified) | `equal` (`diffs=[]`) | `45 / 45 B` exact (`48 B` section exact) |
| **Total** | **2 complete FDEs** | **2,307** | **`0 / 2,307`** | **`2,135 / 2,135` (`100.00%`)** | **`43 / 43` (`172 B`)** | **2 / 2 `equal`** | **1 / 1 exact** |

## Component & Ownership Notes

- Both intervals come from `RE-001-node115-info-api-binary-inventory/open.tsv` where every path up
  the call graph terminates in `info-api`, and both are registered under `"component": "info-api"`.
- For `0x2f0f3b0` (`bole_reserve_view`), `#115` `.data.rel.ro` panic `Location` records point to
  `l1/src/spot_meta.rs:119:33`, `l1/src/spot_meta.rs:590:25`, and `l1/src/spot_meta.rs:1055:9`
  (matching `open.tsv`'s note `weak assets / l1/src/spot_meta.rs` with call-graph root in `info-api`).
- All `43` unlinked RELA slots in `bodies.bin` are `00000000`, and every resolved `#115` destination
  (callees, GOT `.rela.dyn` entries, `.plt`, `.rodata` float/mask constants, both 2,048-byte `[f64; 256]`
  powers-of-10 tables at `0x7cab68` and `0x643528`, and all three panic `Location` records) is checked
  by `verify.py`.

## Build Recipe & Context-Compensation Disclosure

```sh
(cd research/work-items/RE-001-node115-info-api-bole-views-w5/harness && \
  CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 \
  CARGO_TARGET_DIR="$(mktemp -d)" OBJECTS="$(mktemp -d)" \
  RUSTFLAGS="-Cllvm-args=-import-instr-limit=50 -Clinker=$PWD/collect-objects.sh" \
  cargo +1.95.0 build --release --offline --locked -j 2 --target x86_64-unknown-linux-gnu)
```

- Per `docs/TOOLCHAINS.md`, `-Cllvm-args=-import-instr-limit=50` is disclosed as **harness context
  compensation** for compiling a minimal 3-crate stand-in workspace rather than the full upstream
  workspace; it is not claimed as a global `#115` build flag.
- Two independent clean offline builds (`CARGO_INCREMENTAL=0`) produce `44 / 44` byte-identical
  `.rcgu.o` objects and reproduce `bodies.bin` and `census.json` byte-for-byte.

## Verification

```sh
(cd research/work-items/RE-001-node115-info-api-bole-views-w5 && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-001-node115-info-api-bole-views-w5/verify.py --rebuild --self-test
.venv/bin/python3 -B -m unittest -v tests/test_exchange_info_ser_w5_115.py
```

## Limits & Gate Status

- Only the two listed FDEs (`2,307 B` total) are claimed; callee stubs (`borrow_rate`, `make_summary`,
  `eval_token`, `Summary::drop`) and stand-in layout padding are harness scaffolding, not whole-module
  or whole-node equivalence.
- `research/progress.json` is unchanged. **No gate change.**
