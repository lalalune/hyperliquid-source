# RE-012 (#3927): Node #115 `node-runtime` Bound Relocation Placements

## Target

- Binary: `artifacts/node/115/hl-node` (`105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `node-runtime` (issue `#3927`)
- Gates: `identity=false` (unchanged; this packet upgrades 24 already-compared `node-runtime` windows to 100.00% raw-equal without flipping any acceptance gate)

## Scope

Covers all `24` non-raw-equal `node-runtime` byte-windows registered in `research/byte-windows.json` across `10` committed RE-012 packets that already publish complete per-slot relocation bindings (`references` / `bindings`) in their committed `records.json`:

1. `RE-012-node115-gossip-startup-roots` (`1` window, `73 B`)
2. `RE-012-node115-gossip-snapshot` (`1` window, `325 B`)
3. `RE-012-node115-gossip-evm-pages` (`3` windows, `951 B`)
4. `RE-012-node115-gossip-evm-pair` (`1` window, `457 B`)
5. `RE-012-node115-gossip-evm-checkpoint` (`3` windows, `282 B`)
6. `RE-012-node115-cli-result-boundaries` (`7` windows, `633 B`)
7. `RE-012-node115-replica-serialization` (`3` windows, `1,201 B`)
8. `RE-012-node115-visor-state-publication` (`3` windows, `651 B`)
9. `RE-012-node115-gossip-child-status` (`1` window, `382 B`; `0x5135900` is already raw-equal on `main`)
10. `RE-012-node115-gossip-child-verified` (`1` window, `2,836 B`)

No captured binary execution, private keys, or live networking.

## Independent Placement Method

`rebuild.py` reads only the unlinked clean-room compiled body bytes and the independently verified target virtual addresses (`references` / `bindings`) already committed in each source packet's `records.json`, computes each x86-64 PC-relative 32-bit displacement (`target_va + addend - (window_start + offset)`), writes the concatenated placed bodies to `placed.bin` (`7,791` bytes, SHA-256 `a673c46a467aa990aecc0374ca6d05a2df656f2e3f240c3f5d1fb511264f8a08`), and verifies 100.00% byte-for-byte equality against `artifacts/node/115/hl-node`.

## Measured Results

- **Windows upgraded to 100% raw-equal:** `24 / 24` (`7,791 / 7,791` bytes, `0` remaining relocations; `13` first-party `node-runtime` windows + `11` `node-runtime`-owned dependency windows)
- **Relocations placed:** `206 / 206` (`0` mismatches)
- **Raw-equal bytes:** `7,004 -> 7,791 B` (`+787` raw-equal bytes)

## Negative Controls & Verification

- **+8-byte relocation shift controls:** `206 / 206` rejected
- **1-bit body flip controls:** `24 / 24` rejected
- **+4-byte window start shift controls:** `24 / 24` rejected
- **First displacement sign-flip controls:** `24 / 24` rejected
- **Deterministic reproduction (works under `-O`):**
  ```bash
  PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-bound-relocations/rebuild.py
  PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_node_runtime_i3927_bound_relocations_115.py
  (cd research/work-items/RE-012-i3927-node-runtime-bound-relocations && sha256sum -c MANIFEST.sha256)
  ```
