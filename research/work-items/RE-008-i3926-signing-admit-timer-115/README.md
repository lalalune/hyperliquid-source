# RE-008 (#3926) · Node #115 `consensus` signing, admission, timer, and packed-time FDEs

- **Component**: `consensus` (GitHub issue #3926, `node/consensus/*`).
- **Target binary**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node` (`105,896,032` bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates**: Unrebased ELF virtual addresses and half-open `.eh_frame` FDE extents throughout.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` (`x86_64-unknown-linux-gnu`), `--offline --locked` `tikv-jemallocator 0.6.0` (from the existing locked `RE-008-node115-consensus-writer-depth` manifest), Python 3. No captured binary is executed; no networking, private keys, or chain actions.
- **Acceptance gates**: `identity` remains `false`. This bounded batch adds 7 newly matched first-party `consensus` FDEs (`+2,588 B`) without claiming whole-component denominator closure.

## Bounded Question

Can seven previously unmatched first-party `consensus` `.text` FDEs spanning `node/src/consensus/timer.rs` (`0x4eca5d0`), `node/src/consensus/signed.rs` (`0x57e8bd0`, `0x2786870`, `0x2786720`, `0x2786d60`), and `packed_time` `bincode-fork::Encode` (`0x4eca830`, `0x4eca960`) be independently reconstructed in Rust (`rustc +1.95.0 --offline`) with 100.00% relocation-qualified equivalence and exact fixed-layout `S + A - P` resolution?

## Direct Binary Observations & Compiled-Byte Results

Every candidate compares a complete emitted Rust `STT_FUNC` `.text` section against the complete target `.eh_frame` FDE verified in `work/index/node-115-fde.tsv`. Two independent temporary builds (`--write`) produce byte-identical unlinked sections and relocation tables.

| Registry ID | ELF VA range | Bytes | Raw equal | Equal outside relocs | Relocs (`S+A-P` verified) |
| --- | --- | ---: | ---: | ---: | ---: |
| `node115-fp-i3926-consensus-timer-new-4eca5d0` | `0x4eca5d0..0x4eca82c` | 604 | 560 | 560 / 560 | 11 |
| `node115-fp-i3926-consensus-verify-sig-57e8bd0` | `0x57e8bd0..0x57e8d3a` | 362 | 353 | 346 / 346 | 4 |
| `node115-fp-i3926-consensus-admit-block-2786870` | `0x2786870..0x2786a19` | 425 | 389 | 389 / 389 | 9 |
| `node115-fp-i3926-consensus-admit-peer-2786720` | `0x2786720..0x2786861` | 321 | 313 | 313 / 313 | 2 |
| `node115-fp-i3926-consensus-admit-status-2786d60` | `0x2786d60..0x2786e88` | 296 | 268 | 268 / 268 | 7 |
| `node115-fp-i3926-consensus-time-vec-4eca830` | `0x4eca830..0x4eca952` | 290 | 284 | 282 / 282 | 2 |
| `node115-fp-i3926-consensus-time-size-4eca960` | `0x4eca960..0x4ecaa82` | 290 | 284 | 282 / 282 | 2 |
| **Total** | **7 FDEs** | **2,588** | **2,451** | **2,440 / 2,440 (100.00%)** | **37** |

### Anchors & Resolved Edges

- **`0x4eca5d0` (`timer_new`, 604 B)**:
  - Verified `.data.rel.ro` `core::panic::Location` at `0x649dcf8` (`R_X86_64_RELATIVE` -> `.rodata 0x44aead`): `node/src/consensus/timer.rs:17:30` (closes 1 of the 54 consensus Location-referencing FDEs).
  - Verified `.data.rel.ro` `Location` at `0x649cf40` (`R_X86_64_RELATIVE` -> `.rodata 0x44f1ac`): `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/time.rs:962:23`.
  - GOT slots resolve to `0x5cf2150` (`tokio::time::sleep`), `0x6355830` (`malloc`), `0x141e251` (`handle_alloc_error`), `0x1689370` (`<TryFromFloatSecsError as Display>::fmt`), `0x1680e80` (`panic_fmt`), and `0x1680cab` (`panic_in_cleanup`).
- **`0x57e8bd0` (`verify_consensus_sig`, 362 B)**:
  - Dispatches on `L1Map<[u8; 20], u64>` (`Small` binary search at `0x57f54e0` vs inlined `BTreeMap::contains_key` via `memcmp` GOT `0x64dfb50`), invokes signing digest `0x57e8d40`, calls secp256k1 recovery wrapper `0x1536a90` via GOT `0x64e0ad8`, drops thin `anyhow::Error` vtable pointer on `Err`, and compares the 20-byte recovered address via SIMD.
- **`0x2786870` (`admit_signed_block_b`, 425 B)**, **`0x2786720` (`admit_signed_peer`, 321 B)**, **`0x2786d60` (`admit_signed_status`, 296 B)**:
  - All three share the same `Signable` trait admission pattern: look up validator stakes via GOT `0x64e64b0` (`0x595e5c0`), verify signature via GOT `0x64e64b8` (`0x57e8bd0`, matched in this same packet), and (for `Block`) invoke `verify_block_rules` via GOT `0x64e64c0` (`0x59d6b80`).
  - `Block` carries `L1Map` niche `0x8000_0000_0000_0001` on `Parent` and `Option<Qc>` plus `Vec` capacity niche `0x8000_0000_0000_0000` on `Result<Block, ConsensusError>`. `SignedStatus` carries 3-variant niche `3` at `+0x00`.
- **`0x4eca830` (290 B)** and **`0x4eca960` (290 B)**:
  - Reuse `src/node115-certificate-caller/src/packed_time.rs` directly with `?`-propagating `Timestamp::encode` on `VecWriter` (calling `0x5822910` and `0x5821f30`) and `SizeWriter` (calling `0x5822b90` and `0x58220e0`).

## Inferences & Limits

- Opaque boundaries (`tokio_time_sleep_stub`, `drop_sleep_opaque`, `drop_parent_stub`, `drop_status_stub`, `stakes_for_stub`, `verify_block_rules_stub`, `recover_signer_stub`, `signing_digest_local`) model ABI-verified external calls; their own bodies are outside these 7 FDE extents (except `0x57e8bd0`, which is itself reconstructed here).
- Fixed-layout `S + A - P` checks confirm exact destination consistency at observed ELF coordinates; they do not establish whole-binary linkage or recover an original linker script.
- Remaining unmatched `consensus` FDEs, relocation placements across existing `consensus` windows, data/vtable/unwind integration, and whole-component `identity` remain open.

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) records the exact local verification commands and outputs, including deterministic double-build (`verify.py --write`), `--self-test`, `sha256sum -c MANIFEST.sha256`, `tools/verify_packets.py`, and `unittest` (`tests/test_consensus_i3926_signing_admit_timer_115.py`).

Proof of change: Adds 7 previously unmapped first-party `consensus` FDEs (`+2,588 B`, lifting staged `consensus` coverage in `tools/byte_progress.py::load_coverage` from `264w / 94,166 B` to `271w / 96,754 B`, zero overlaps, 100.00% equal outside recorded ELF `SHT_RELA` fields).

Runtime logs: [offline.log](offline.log), [records.json](records.json), and [bodies.bin](bodies.bin). Negative controls verified:
- 7/7 non-relocation 1-byte bit-flip mutations rejected by `byte_progress.compare`.
- 7/7 truncated-body mutations rejected by `byte_progress.compare`.
- 37/37 `+1` destination-shift mutations rejected by fixed-layout `S + A - P` validation.
- Synthetic duplicate/overlapping target window rejected by `byte_progress.load_coverage`.

## Reproduce

```bash
D=research/work-items/RE-008-i3926-signing-admit-timer-115
(cd "$D" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 tools/verify_packets.py "$D"
PYTHONDONTWRITEBYTECODE=1 python3 "$D/verify.py" --self-test
PYTHONDONTWRITEBYTECODE=1 python3 "$D/verify.py" --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_consensus_i3926_signing_admit_timer_115.py
```
