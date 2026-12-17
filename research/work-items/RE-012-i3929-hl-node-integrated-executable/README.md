# RE-012 · Node #115 Integrated Executable Verification (`RR-06`)

Issue #3929 (Node #115 acceptance audit — Release Requirement #6: *Integrated executable* — build the actual node with pinned manifests, lockfiles, compiler and linker; exercise startup, configuration and clean shutdown).
Target: Linux x86-64 **hl-node #115**, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

Does the integrated `src/hl-node` executable compile and test completely offline from pinned manifests and lockfiles using the exact Rust 1.95.0 compiler and LLD 22.1.2 linker of node #115, and does it cleanly exercise startup, all 14 CLI subcommands, gossip configuration loading/rejection, HTTP `/health` + `/info` + `/evm` serving, persistent restart recovery, clean `POST /shutdown` (exit `0`), and fail-closed corrupt-state rejection (exit `4`)?

Measured directly against the freshly built Linux x86-64 release binary (`src/hl-node`) and preserved in [acceptance.json](acceptance.json) and [runtime-acceptance.log](runtime-acceptance.log):

| Check | Observed Result | Status |
| --- | --- | --- |
| Offline empty-`CARGO_HOME` release build (`cargo +1.95.0 build --offline --locked --release --bin hl-node`) | Exit `0` in 33 s (`385` locked packages, `0` external sources; `8,610,248 B` ELF, `4,750,647 B` `.text`) | PASS |
| Offline empty-`CARGO_HOME` release test suite (`cargo +1.95.0 test --offline --locked --release`) | **54** test binaries, **301 passed, 0 failed, 0 ignored** in 47 s | PASS |
| Compiler & linker provenance (`.comment`) | Exact match: `rustc version 1.95.0 (59807616e 2026-04-14)` and `Linker: LLD 22.1.2` | PASS |
| Loader security policy (`PIE`, `PT_INTERP`, `RELRO`, `BIND_NOW`, `NX stack`, `PLTREL=RELA`, no `DT_RELR`) | **6 / 6** policies match `artifacts/node/115/hl-node` | PASS |
| CLI version & subcommands | `--version` matches exact `#115` stamp (`28076c144c66...`); **14 / 14** subcommands pass `--help` & `--version` (`rc=0`) | PASS |
| Configuration & negative controls | Valid `override_gossip_config.json` + `--dry-run` pass (`rc=0`, 26 linked subsystems); **6 / 6** invalid CLI/config controls fail closed (`rc=2`/`rc=4`) | PASS |
| Boot #1 startup, HTTP APIs & clean shutdown | `/health` 200, `/info exchangeStatus` 200, unloaded-state `meta`/`clearinghouseState` fail-closed 500, `/evm eth_chainId` `0x3e6` 200, batch 200, oversized 413, `POST /shutdown` 200 -> **exit `0`** | PASS |
| Boot #2 restart & state persistence | Clean restart against persisted `--data-dir` matches Boot #1 height & ABCI root (`0xf336ef6d...`), clean `POST /shutdown` -> **exit `0`** | PASS |
| Boot #3 corrupt checkpoint negative control | Corrupted `lt_hashes.json` rejected fail-closed with **exit `4`** | PASS |

## Honest limits & open gaps outside `RR-06`

- **Whole-ELF / `.text` identity (`RR-04` / whole-ELF):** Rebuilt `hl-node` `.text` is `4,750,647 B` vs `83,719,936 B` in target `#115` (`5.67%`). This packet makes **no** binary-equivalence or whole-ELF claim.
- **Dynamic library parity (`RR-03`):** Rebuilt `hl-node` links `3/7` target `DT_NEEDED` libraries (`libgcc_s.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2`); `4/7` (`libstdc++.so.6`, `libssl.so.3`, `libcrypto.so.3`, `libm.so.6`) remain open under `RR-03`.
- **Live public P2P networking & chain sync (`RR-08`, `RR-09`, `RR-10`):** Public Mainnet/Testnet networking remains disabled and unauthorized; live chain sync and load/production ops remain open.

## Offline replay

```bash
p=research/work-items/RE-012-i3929-hl-node-integrated-executable
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" --self-test
python3 -m unittest -v tests/test_i3929_hl_node_integrated_executable_115.py
```

Raw replay output is preserved in [offline.log](offline.log).
