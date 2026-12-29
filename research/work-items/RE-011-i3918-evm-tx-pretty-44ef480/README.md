# RE-011 #3918 | Node #115 EVM `TransactionWire` Pretty JSON Serializer (`0x44ef480`)

Part of `#3918`. No gate change.

Clean-room MIT Rust reconstruction and exact `.eh_frame` unwind verification of a previously
unregistered first-party `evm` serializer in Linux x86-64 `artifacts/node/115/hl-node`
(SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, strictly read-only, never executed).

## Scope & Results

| Window | Function | Extent (B) | Non-reloc equal | Relocs (pred / target-filled) | Raw equal | Unwind | Caller |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| `0x44ef480..0x44f0fd2` | `TransactionWire::serialize` (pretty JSON, `ruint::Uint<64, 1>` inline) | 6,994 | 6,266 / 6,266 (`0` diffs) | 182 (5 / 177) | 6,344 / 6,994 | `equal` (`de0efbb4c9e216bf`, FDE `80 B`, LSDA `0 B`) | `0x44f2240` @ `0x44f2314` |

- **Jump table**: `0x7d0200` (5 signed PC32 offsets relative to `0x7d0200`, arms relative to `0x44ef480`: `0x3a, 0x242, 0x13e, 0x1c0, 0xbc` for `Legacy`, `Eip2930`, `Eip1559`, `Eip4844`, `Eip7702`).
- **Relocations**: all `182` RELA slots (`728 B`) remain unlinked `00000000` placeholders in `bodies.bin` and are statically verified in Node `#115` (`5` predicted dynamic/GOT/PLT symbols + `177` target-filled FDE/GOT/rodata/relro destinations, including all 44 `.rodata` string literals).
- **Determinism**: dual clean offline `--locked` rebuilds from scratch (`rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level=3`, `overflow-checks=true`, `lto="thin"`, `codegen-units=4`) produce byte-identical `bodies.bin` (`885d2d4ad8b0ca5bd2a0f54c51405cbb296f4b1d087727f3fc89b5ff96440fc4`), normalized relocations, and `.eh_frame` FDE (`de0efbb4c9e216bf`).
- **Locked repo-vendored crates** (`harness/Cargo.lock`, assembled offline from unmodified `src/node-runtime/vendor`, `src/node115-db/vendor/{ruint-1.21.1,alloy-rlp-0.3.17}`, `src/node115-l1-block-number-precompile/vendor/ruint-macro-1.2.1`, `src/hl-node/vendor/arrayvec-0.7.9`, and `src/net-utils/vendor/bytes-1.12.2`): `alloy-rlp 0.3.17`, `arrayvec 0.7.9`, `autocfg 1.5.1`, `bytes 1.12.2`, `itoa 1.0.19`, `memchr 2.8.3`, `num-traits 0.2.19`, `proc-macro2 1.0.107`, `quote 1.0.47`, `ruint 1.21.1`, `ruint-macro 1.2.1`, `serde 1.0.229`, `serde_core 1.0.229`, `serde_derive 1.0.229`, `serde_json 1.0.154`, `syn 3.0.10`, `unicode-ident 1.0.27`, `zmij 1.0.23`.

## Denominators (Base `06c1fb2ac`)

- `research/catalogue/byte-coverage.json` (`components.evm`): `616` -> `617` windows (`1,075,830` -> `1,082,824 B`, `+6,994 B`; equal non-reloc `1,075,266` -> `1,081,532 B`, `+6,266 B`).
- `research/catalogue/byte-coverage.json` (`totals.node115`): `134,537` -> `134,538` windows (`79,053,188` -> `79,060,182 B`).
- `research/work-items/RE-011-node115-evm-binary-inventory/open.tsv`: closes `1` of `16` currently unregistered functions on base `06c1fb2ac` (`68,570` -> `61,576 B` remaining unregistered; `2` more / `7,291 B` pending in open PR `#65064`).

## Reproduce & Verify (Offline)

```sh
(cd research/work-items/RE-011-i3918-evm-tx-pretty-44ef480 && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-011-i3918-evm-tx-pretty-44ef480/verify.py --rebuild --check --self-test
.venv/bin/python3 -B -m unittest -v tests/test_evm_tx_pretty_44ef480_115.py tests.test_committed_evidence_text.CommittedEvidenceText.test_controls
```
