# RE-004 Node #115 `assets` Built-Gate Closure

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `assets` (Issue #3908)
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)` on `Linux 7.0.0-44-generic x86_64`
- **Base commit:** `da99cd100beb480eb2f0c502e6c30408da80944d`

## Closure Items Addressed (Verifier Audit #326)

1. **Toolchain documentation aligned to `rustc 1.95.0`:** Updated the 6 crate
   READMEs that still referenced `rustc 1.94.1` (`node115-quantity-preparation`,
   `node115-price-core`, `node115-signed-bound-kernel`, `node115-spot-decimal`,
   `node115-perp-tier-selector`, `node115-quantity-change`) and refreshed their
   corresponding `MANIFEST.sha256` entries.
2. **Full-scope coverage documented:** Added `src/node115-assets/README.md`
   documenting `Px`/`Sz`/`Szi`/`Ntl`/`Ntli`/`Wei`/`Usdc`/`UsdcSigned`,
   `wire_qty`, `Pdi`/`PerpAsset`/`SpotAsset`/`Token`, `PerpMeta`/`SpotMeta`,
   and all 13 re-exported micro-crates.
3. **Clean-`CARGO_HOME` offline test verification:** All **21/21** `assets`
   crates in `research/components.json` pass
   `CARGO_HOME=<empty> cargo +1.95.0 test --offline --locked` with
   **165 tests passed, 0 failed, and 0 `crates.io` registry entries**
   across all 21 `Cargo.lock` files. Raw command output is recorded in
   `offline.log`.

This packet supports the `assets` `built` gate only; `behavior` and `identity`
gates remain governed by their separate evidence requirements.
