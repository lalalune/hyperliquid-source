# RE-012 #3927 · Offline `#115` Emulation & Parity Closure for Firewall Alert, Gossip RPC Cache Retention & Cold Quorum Load

- **Component**: `node-runtime` (`src/node-runtime`), `Part of #3927`
- **Target**: Linux x86-64 `artifacts/node/115/hl-node` (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). Never executed; read and interpreted offline only via `tools/x86_115.py`.
- **Rust counterparts**:
  - [`src/node-runtime/src/firewall.rs`](../../../src/node-runtime/src/firewall.rs): `skips_firewall_mismatch_alert`, `is_rfc1918_private`, `lookup_ip_disallowed`, `evaluate_firewall_mismatch_alert`
  - [`src/node-runtime/src/gossip_rpc.rs`](../../../src/node-runtime/src/gossip_rpc.rs): `GossipRpc::retain_client` (`while` eviction loop matching `#115` `0x5a5d7f0..0x5a5d874`)
  - [`src/node-runtime/src/connections/quorum.rs`](../../../src/node-runtime/src/connections/quorum.rs): `cold_quorum_path`, `load_cold_quorum`, `ColdQuorumArcPayload`, `LoadedColdQuorum`
- **Rust differential suite**: [`src/node-runtime/tests/firewall_gossip_quorum_emulation_115.rs`](../../../src/node-runtime/tests/firewall_gossip_quorum_emulation_115.rs) (`#![forbid(unsafe_code)]`, cross-checks all `67` vectors in `vectors.jsonl` + exhaustive `AwsName` skip mask + real 150,000-entry cache eviction boundary).

## Exact `.eh_frame` FDEs & Reachable Instruction Coverage

Verified against both `tools/x86_115.py` and GNU `readelf -wf`:

| Entry VA | Extent `[start, end)` | Bytes | Role | Reachable insns | Total insns | Unvisited |
| --- | --- | ---: | --- | ---: | ---: | --- |
| `0x4d56d10` | `[0x4d56d10, 0x4d571fe)` | 1,262 | `firewall_ips_alert_check` (`node/src/firewall_ips.rs:63:13`) | 266 / 266 (100%) | 267 / 290 | 23 unwind landing-pad insns (`>= 0x4d5719e`) |
| `0x4d56a00` | `[0x4d56a00, 0x4d56d0d)` | 781 | `firewall_lookup_ip_disallowed` | 213 / 213 (100%) | 216 / 217 | 1 align `nop` (`0x4d56b1f`) |
| `0x57f6b50` | `[0x57f6b50, 0x57f6cc5)` | 373 | `firewall_small_binary_search` (`VecDeque::binary_search_by`) | 118 / 118 (100%) | 120 / 121 | 1 unreachable valid-`VecDeque` guard (`0x57f6cc3`) |
| `0x5a5d5a0` | `[0x5a5d5a0, 0x5a5d950)` | 944 | `gossip_rpc_retain_client` (`node/src/gossip_rpc.rs:245:43`) | 194 / 194 (100%) | 196 / 233 | 1 align `nop` (`0x5a5d814`) + 1 unreachable `rdx!=0 && rdx%8==0 && rdx<8` guard (`0x5a5d8a1`) + 1 `ud2` (`0x5a5d8b5`) + 34 unwind insns (`>= 0x5a5d8e1`) |
| `0x5a6d760` | `[0x5a6d760, 0x5a6db2a)` | 970 | `cold_quorum_load` (`node/src/node.rs:1012-1013`) | 148 / 148 (100%) | 148 / 184 | 1 dead `jmp` after noreturn (`0x5a6da90`) + 1 `ud2` (`0x5a6daaa`) + 34 unwind insns (`>= 0x5a6daac`) |
| `0x59dbfb0` | `[0x59dbfb0, 0x59dbfc4)` | 20 | `cold_quorum_str_fmt` (`String::fmt`) | 5 / 5 (100%) | 5 / 5 | none |
| `0x1689420` | `[0x1689420, 0x168952a)` | 266 | `cold_quorum_u64_fmt` (`u64::fmt`) | 67 / 67 (100%) | 68 / 68 | none |

Additionally, static helper FDEs `0x51eab50..0x51eacea` (`firewall_retain_extract_if`) and `0x5b91e90..0x5b92196` (`firewall_collect_allowed_iter`) are bound via `readelf -wf` and GNU `objdump` opcode anchors (`0x51eabd2: test al, al; jne 0x51eac93`, `0x5b91f1d: cmp byte [rdx+0x18], 1`, `0x5b91f5f: cmp byte [rdx+0x20], 0`).

## Observed `#115` Semantics Closed in `src/node-runtime`

1. **Firewall Mismatch Alert (`0x4d56d10`, `0x4d56a00`)**:
   - Host skip gate on `STATIC_CONFIG.aws_name` (`0x4d56d36..0x4d56d48`, `cmp $0x12; bt $0x50006`): skips evaluation on `{DummyTokyo(1), DummyTokyo2(2), Eb(16), Ee(18)}`.
   - `FirewallEntry` (`allowed: bool` at value `+0x18`, `name: String` at `+0x00..+0x18`): `0x5b91e90` collects `firewall_allowed = { ip | entry.allowed == true }`.
   - `0x4d56a00` checks `ip` directly in the firewall map, falling back to the first matching `PRIVATE_TO_PUBLIC` (`0x64fdf90`) NAT entry when `ip` is RFC1918 private (`10/8`, `172.16/12`, `192.168/16`), returning `Option<bool>` (`0 = Some(false)` allowed, `1 = Some(true)` blocked, `2 = None` absent).
   - `0x4d56fb5..0x4d57053` computes `abci_ips \ firewall_allowed`, then `0x51eab50` (`test al, al; jne remove`) retains only elements where `0x4d56a00` returns `0` (`Some(false)`).
   - `0x4d57084..0x4d570b6` triggers alert `"firewall does not match validators"` (`.rodata 0x916032`, 34 B encoded as `0x45 = (34 << 1) | 1`) iff `!abci_minus_firewall.is_empty() || firewall_minus_abci.len() > 6` and `BucketGuard::guard` (`0x154ce40`) returns `true`.
2. **Gossip RPC Client Cache Retention (`0x5a5d5a0`)**:
   - Handles both `Small` (`VecDeque`, 24 B stride) and `Large` (`BTreeMap`, rightmost spine descent with 8-way unrolled + remainder loops) representations, falling back to `self + 0x38` when empty.
   - Extracts predecessor round (`QC` -> `qc.round`; `Timeout` -> `opt_qc.unwrap_or(tc.qc).round`), clears cache on discontinuity (`last != predecessor`), inserts at `basis.saturating_add(1)` (`QC` -> `qc.round`, `Timeout` -> `tc.round`), and loops `while len > 150_000` (`0x249f0`) calling `pop_first().unwrap()` (`node/src/gossip_rpc.rs:245:43`).
   - Updated `src/node-runtime/src/gossip_rpc.rs::GossipRpc::retain_client` from `if` to `while` to match `#115` `0x5a5d7f0..0x5a5d874`.
3. **Cold Quorum Load (`0x5a6d760`)**:
   - Formats `{home_dir}/hyperliquid_data/replay_deploy_cold_quorum/{height}.json` via `.rodata 0x43bf07`, `0x59dbfb0` (`String::fmt`), and `0x1689420` (`u64::fmt`).
   - Unwraps loader `Result` (`node/src/node.rs:1013:14` on `Err`), returns `None` on `Ok(None)`, and on `Ok(Some(quorum))` invokes `0x5647da0` with `"initial_nv_stream_greeting_src"` (`.rodata 0x93b0f0`, len `30`) and packs an `0xb0`-byte `ArcInner` (strong=1, weak=1, `height` at `+0xa8`).

## Verification & Mutants

- **Vectors**: `67` total (`24` `firewall_lookup`, `13` `firewall_alert`, `21` `gossip_retain`, `9` `cold_quorum`; `11,784` emulated x86-64 steps; `vectors.jsonl` SHA-256 `b3ee519869ea18bb998ed8ad2abeb94dec151f5395080410e69e244ebcb8eaa6`).
- **Caller-buffer poison independence**: `67/67` vectors identical across `0xA5`, `0x00`, and `0xCC`.
- **Surgical ELF mutants**: `32/32` KILLED **purely semantically** (`0` unmapped-memory fault catches; `objdump_verified=29/29` for `.text` + `3` `.rodata` mutants).
- **Isolated Rust mutants**: `14/14` KILLED (`rc=101`, `"test result: FAILED."`) across `firewall.rs`, `gossip_rpc.rs`, and `connections/quorum.rs`.

## Reproduce

```sh
PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu \
  research/work-items/RE-012-i3927-firewall-gossip-quorum-emulation-115/verify.py --check \
  | diff -u research/work-items/RE-012-i3927-firewall-gossip-quorum-emulation-115/offline.log -
(cd research/work-items/RE-012-i3927-firewall-gossip-quorum-emulation-115 && shasum -a 256 -c MANIFEST.sha256)
cargo test --manifest-path src/node-runtime/Cargo.toml --offline --locked --test firewall_gossip_quorum_emulation_115
```
