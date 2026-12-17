# RE-001: Node #115 `vaults` call target: serde_json `serialize_entry<str, u64>`

- **Component ID**: `vaults` lane (issue #3925); windows attributed to `foundation` / `vendored-crates:serde_json`
- **Target**: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Claim status**:
  - **Observation**: a rustc 1.95.0 ThinLTO rebuild of serde_json 1.0.154 `SerializeMap::serialize_entry<str, u64>`
    (compact formatter, `Vec<u8>` writer) gives a 396-B body that is relocation-qualified against the complete
    `.text` FDEs **0x2ebf720** and **0x159b710**: 0 non-relocation byte differences, 9 relocations (36 B) each,
    each relocation symbol resolves to one target address, the `.rodata` literal ("internal error: entered
    unreachable code") is byte-equal. In both windows each called function is itself masked-equal to the rebuilt callee:
    `format_escaped_str_contents` (552 B: 0x2ecabd0 / 0x159cbe0), `Serializer::serialize_u64` (434 B:
    0x2eac1f0 / 0x1599300) and `RawVecInner::reserve::do_reserve_and_handle` (142 B: 0x2ef3770 / 0x14cac50).
    **2 new windows, 792 B.**
  - **Observation**: 0x2ebf720 is reached by 24 rel32 call sites. Two of them come from the registered vaults serializers
    0x2ed7b10 (`VaultSummaryApi`) and 0x2ed8510 (`VaultEquityEntry`, the `lockedUntilTimestamp` field). The other 22
    come from exchange, dex-registry, orderbook, info-api, staking, consensus, fees, risk and assets windows, plus one
    unregistered site. 0x159b710 is reached by 5 call sites in foundation windows.
  - **Negative result**: the same masked body also occurs at 0x159c8b0. Its value call there goes to the 474-B FDE 0x1599120, which starts with
    `neg`/`cmovs` (an i64 writer), not a body equal to the rebuilt 434-B u64 writer. That makes it a different
    instantiation (most likely `<str, i64>`), so it is **not claimed**.
  - **Inference**: the function is a generic dependency instantiation shared across components, so the windows are
    registered as `foundation` (as is the u64 writer 0x2eac1f0 they call), not as `vaults`. For vaults this closes
    the identity of one call target of two registered vaults windows.
  - **Unresolved**: the vaults identity gate stays open. The parent windows 0x2ed7b10 / 0x2ed8510 still carry the residual
    relocations recorded in `RE-001-i3925-vaults-remaining-relocations`; this packet does not rewrite them.
- **Harness shape** (each item steers inlining only; see `harness/src/main.rs` and the exploration notes in `offline.log`):
  only u64-valued struct fields, so `serialize_key<str>` has a single caller and is inlined; `collect_str` users keep
  `format_escaped_str_contents` out of line; `Vec<usize>`/`Vec<Su>` sequences keep `serialize_u64` out of line;
  `Vec::reserve` on several element layouts keeps the `elem_layout` arguments; `codegen-units = 256`. With 16 CGUs the body is also 396 B, but 12
  bytes differ: the writer load is hoisted above the `state = Rest` store.

## Reproduce

```bash
(cd research/work-items/RE-001-i3925-vaults-json-u64-entry && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-001-i3925-vaults-json-u64-entry/verify.py
python3 -B research/work-items/RE-001-i3925-vaults-json-u64-entry/verify.py --rebuild
python3 -B research/work-items/RE-001-i3925-vaults-json-u64-entry/register.py
python3 -B -m unittest -v tests/test_vaults_i3925_json_u64_entry_115.py
```

The default `verify.py` checks committed bytes against the target without a compiler. `--rebuild` needs
`cargo +1.95.0` and downloads the pinned crates. `register.py` is idempotent. No captured binary is executed.

## Files

- `harness/` clean-room Rust harness (MIT), `Cargo.lock` pinned (serde 1.0.230, serde_json 1.0.154, itoa 1.0.11,
  tikv-jemallocator 0.6.0).
- `bodies.bin` rebuilt 396-B body; `records.json` per-window comparison, relocations, destinations, callee checks,
  negative controls (360/360 bit flips, 9/9 relocation shifts, truncation rejected) and the unclaimed hit.
- `verify.py`, `register.py`, `offline.log` (commands and outputs, including the negative results).
