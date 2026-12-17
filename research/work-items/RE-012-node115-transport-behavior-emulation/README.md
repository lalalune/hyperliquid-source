# RE-012 | Node #115 `transport` Live Emulated Behavior & Differential Suite (Issue #3911)

- **Component:** `transport` (`net_utils/*`, TCP framing, LZ4, IP admission, rate-limiting, `ProfiledRwLock`, channels, peer-stream wire codecs, H2/HTTP framing)
- **Target release (exclusive):** Linux x86-64 node #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Static emulation only:** The captured executable is never executed. All `#115` machine code is decoded and interpreted offline by `tools/x86_115.py` after verifying the target SHA-256.

## Live Emulated `#115` Differential Coverage (115 New Vectors + 3 Sibling `x86_115.py` Packets)

[`emulate.py`](emulate.py) executes **12 `#115` `.text` FDEs across 11 entrypoints** and generates [`vectors.tsv`](vectors.tsv) (`115` vectors) + [`records.json`](records.json), replayed differentially in [`src/net-utils/tests/behavior_emulation_115.rs`](../../../src/net-utils/tests/behavior_emulation_115.rs):

1. **Framing & LZ4 Decompression (`0x477f8c0`, `2,658 B` + real `#115` overlap-copy callee `0x477e5c0`, `276 B`) — `36` vectors:**
   - Truncated 0..3-byte headers (`DecodeError::Header`), `max_size` boundary & overflow (`DecodeError::Limit`), empty payload, short & multi-byte extended literals (`1..270 B`), non-overlapping matches, RLE (`offset=1` up to `280 B`), overlapping copies (`offset=2, 3, 5`), multi-sequence blocks, underfilled payloads, zero-offset, history underflow, truncated literals/offsets/extensions, and output overflow.
   - Replayed byte-for-byte & error-variant-for-error-variant against `net_utils::lz4::decompress_size_prepended` (`node115_lz4_decode`).
2. **IP Admission (`0x4770f40` `IpSemaphore::try_acquire`, `409 B`) — `16` vectors:**
   - Closed-bit rejection (`tag=0`), global exhaustion (`tag=1`), atomic permit decrement by 2 on acquire (`Some`), and per-IP denial rollback via `0x5ce5310` restoring exact global permits & Arc refcounts.
   - Replayed differentially against `net_utils::ip_semaphore::IpSemaphore`.
   - Paired with sibling live `x86_115.py` packet `RE-012-node115-server-is-node-ip` (`0x4fc4e60` flat/BTree IP table lookup + `src/net-utils/src/tcp/admission/node_ip_vectors.rs`).
3. **`ProfiledRwLock` Site-Row Collapse (`0x477c6b0`, `450 B`) — `14` vectors:**
   - Empty, singleton, unique, adjacent pair, triple, leading/middle/trailing duplicates, non-adjacent identical keys, empty-string keys (cap=0, 0 frees), and mixed-length keys verifying exact swap-incoming-into-retained-slot semantics.
   - Replayed differentially against `net_utils::rw_lock::collapse_report_runs`.
4. **Peer-Stream Wire Codecs & Framing Diagnostics — `49` vectors:**
   - `0x232d9e0` (`<Vec<WireSignature> as bincode::Encode>::encode`, `251 B`, `14` vectors): `len=0..4` with 72-byte element forwarding, varint length-encode errors (`tags 0..7`), and element-encode early-exit error propagation.
   - `0x2674690` (`NodeIp::visit_str`, `47 B`, `10` vectors), `0x26745e0` (`NodeIp::visit_bytes`, `170 B`, `10` vectors), `0x26a18b0` (`NodeIp::expecting`, `25 B`, `"enum NodeIp"`).
   - `0x4783180` (`AlertConfig` field `expecting`, `25 B`, `"field identifier"`) & `0x47831a0` (`AlertConfig` struct `expecting`, `25 B`, `"struct AlertConfig"`).
   - `0x2b40880` (`<TcpGreeting as Debug>::fmt`, `253 B`, `6` vectors): exact struct name `"TcpGreeting"` and field layout `send_abci@+0`, `broadcast_group@+1`, `id@+2` across compact/alternate/error modes.
   - `0x2600090` (`frame_len_diag`, `120 B`, `6` vectors): exact `10,000` (`0x2710`) budget and `"[...]"` truncation marker.
   - Paired with sibling live `x86_115.py` packets `RE-012-node115-rejection-encode-validation` (`0x58619b0`, `23` vectors / `18` byte-patch controls) and `RE-012-node115-peer-waiter-validation` (channel/waiter waker interleaving, `25` vectors / `11` controls).

## Negative Controls (`10/10` `#115` Byte-Patch Controls Rejected)

`emulate.py --self-test` applies 10 single-site byte mutations directly to the in-memory `#115` image (`lz4_header_threshold`, `lz4_limit_branch_invert`, `ip_sem_closed_bit_mask`, `ip_sem_permit_threshold`, `rw_collapse_min_len`, `wire_sig_ok_tag`, `nodeip_visit_str_magic`, `nodeip_visit_bytes_tag`, `tcp_greeting_name_len`, `frame_len_diag_budget`) and asserts that every single patch alters the emulated output rows.

## Observations vs Inferences & Scope Limits

- **Observed:** Every vector in `vectors.tsv` is produced by interpreting the authenticated `#115` bytes in `tools/x86_115.py` with explicit stubs for libc/allocator/external boundaries (`__rust_alloc`, `sdallocx`, `memmove`, `memcpy`, `memset`, `bcmp`, `fmt::Write`).
- **Inferred / Scope Limits:** Async runtime scheduling, kernel TCP sockets, and live wall-clock intervals are tested via deterministic offline unit/integration suites across all `19/19` `transport` crates rather than live network I/O. Compiled-byte `identity` remains `false`.

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-node115-transport-behavior-emulation/emulate.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_transport_behavior_emulation_115 -v
CARGO_HOME=/tmp/empty_cargo_home cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --all-features --test behavior_emulation_115
```
