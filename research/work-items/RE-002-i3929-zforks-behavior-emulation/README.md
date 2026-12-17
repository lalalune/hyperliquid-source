# RE-002 · Live `#115` Differential Emulation of Open `z_forks` (`reth-rpc-server-types`, `reth-ethereum-forks`, `reth-rpc-eth-types`)

- **Issue / Requirement:** #3929 — Release Requirement `RR-02` (Private forks and unassigned code).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Claim Status:** Observation for live `tools/x86_115.py` interpreted execution against the pinned ELF and static table extraction (no captured binary execution); function/type names are inferred. `RR-02` remains honestly `open`.

## Bounded Question & Result

Do the compiled `#115` bodies of three open `z_forks/reth-*` private forks behave identically to their inferred upstream semantics across boundary, 128/256-bit arithmetic, deduplication, and panic paths?

[emulate.py](emulate.py) interprets the pinned `#115` ELF bytes directly via `tools/x86_115.py` (never executing the captured binary) across **58 differential vectors** and **8 live single-instruction binary-mutation controls** (`8/8` alter output), recorded in [vectors.tsv](vectors.tsv):

1. **`z_forks/reth-rpc-server-types` (`0x5bda990..0x5bdaabd`, 301 B — 1/1 Location-FDE, 12 vectors):**
   - Executes `rpc_err()` live with real `#115` callees `0x5bdb900` (`const_hex::encode_prefixed`), `0x5bda010` (`serde_json::value::to_raw_value`), and `0x5bdad70` (`serde_json` string escaper).
   - Verifies `data = None`, empty `b""` -> `"0x"`, 1/4/17/36-byte payloads, all hex nibbles `0..=f`, negative JSON-RPC error codes, and the `Err` branch hitting `unwrap_failed` with `"serializing String can't fail"` at `.data.rel.ro 0x64bee70` (`z_forks/reth-rpc-server-types/src/result.rs:143:18`).
2. **`z_forks/reth-ethereum-forks` (`0x5bd51a0..0x5bd5668`, 1,224 B — 1/1 Location-FDE, 34 vectors):**
   - Verifies all **25/25 `EthereumHardfork` enum variants** (`0=Frontier` .. `24=Amsterdam`, incl. `Bpo1..Bpo5`) directly from `.data.rel.ro 0x64be9c8` and `.rodata 0x940c50`.
   - Executes `ChainHardforks::insert()` live with real `#115` callees `0x5bcf360` (`Vec` dedup via `dyn Hardfork` vtable `0x64be970` -> `0x144dcd0`), `0x5bd18f0` (`BTreeMap::remove`), `0x5bd4ea0` (`BTreeMap::insert`), `0x5bc3e50`, `0x5bc61d0`, `0x5bc5930`, and `0x5bcf0e0`.
   - Establishes exact `ForkCondition` enum tag encoding (`0=TTD(None)`, `1=TTD(Some)`, `2=Block`, `4=Timestamp`, `5=Never`), total ordering `Block < TTD < Timestamp < Never`, `TTD` tie-breaking across `(activation_block_number, fork_block, 256-bit total_difficulty across all 4 u64 limbs)`, and duplicate-fork replacement + re-sorting.
3. **`z_forks/reth-rpc-eth-types` (`0x2355610..0x23558f1`, 737 B — `fee_history.rs:34:28`, 12 vectors):**
   - Executes the synchronous gas-used & effective-priority-fee collector live across empty ranges, tx types `0` (Legacy), `1` (EIP-2930), `2` (EIP-1559), `3` (EIP-4844), and `4` (EIP-7702), `fee < base_fee -> 0` clamping, `min(max_fee - base_fee, max_tip)`, `u128 > 2^64` values, non-zero `start_idx`/`prev_cum_gas`, and `cumulative_gas_used < prev_cumulative_gas` subtraction underflow hitting `0x64df848` with Location `0x642d118` (`z_forks/reth-rpc-eth-types/src/fee_history.rs:34:28`).

## Controls & Limits

- **8/8 live `#115` binary-mutation controls** (`0x5bdb947`, `0x5bda9dc`, `0x5bd5264`, `0x5bd530a`, `0x5bd5357`, `0x5bd53a8`, `0x23556b3`, `0x23556dc`): each single-instruction patch alters the derived vector table (`emulate.py --self-test`).
- **Limits:** `0x5bdb900` runs with `cpuid` SSSE3 bit cleared to exercise its pure scalar hex encoder (`0x5bd9eb0` SSSE3 encoder is already matched in `research/byte-windows/`); `0x5bdbdd0` (`ErrorObject::owned`) is stubbed to inspect its exact arguments. This packet verifies runtime behavior of these 3 fork FDEs without claiming `RR-02` closure.

## Offline Replay

```bash
p=research/work-items/RE-002-i3929-zforks-behavior-emulation
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 "$p/emulate.py" --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_zforks_behavior_emulation_115.py
```

Verbatim replay output is preserved in [offline.log](offline.log).
