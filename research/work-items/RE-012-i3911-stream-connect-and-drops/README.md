# RE-012-i3911-stream-connect-and-drops

Issue: `#3911` (`Node #115 acceptance: Network transport (transport)`)
Component: `transport` (`src/net-utils`)
Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`105,896,032` bytes, Linux x86-64 ELF64)

## Scope and Findings

Reconstructs and matches **9 brand-new, strictly disjoint unmatched `.text` FDEs (`+2,748 B`)** directly from the workspace `src/net-utils` crate (`cargo +1.95.0 --release --offline --locked`, `-C opt-level=3 -C overflow-checks=yes -C lto=thin`, `tikv-jemallocator 0.6.0`, `tokio 1.52.3`):

### 7 First-Party `transport` FDEs (`+2,494 B`, `0` non-relocation diffs)
1. **`node115-fp-i3911-stream-connect-2b782e0`** (`0x2b782e0..0x2b788de`, `1,534 B`, `51` relocs)
   - `net_utils::tcp::client::Stream::connect` async poll in the `0x2b7*` CGU (sibling of `0x5ab3b90`, differing solely because `tokio::net::TcpStream::connect_mio` at `0x2b13800` is outlined when `tokio::net::TcpSocket::connect` also calls `connect_mio`).
2. **`node115-fp-i3911-stream-drop-2ab9750`** (`0x2ab9750..0x2ab9808`, `184 B`, `16` relocs)
   - `core::ptr::drop_in_place::<net_utils::tcp::asynchronous::Stream>` (CGU `0x2ab*`), calling `0x2abc8b0` (`Traffic` drop) and `0x2ab8d80` (`Compression` drop) on both normal and unwind paths.
3. **`node115-fp-i3911-stream-drop-2c9d280`** (`0x2c9d280..0x2c9d338`, `184 B`, `16` relocs)
   - `core::ptr::drop_in_place::<net_utils::tcp::asynchronous::Stream>` (CGU `0x2c9*`), calling `0x2ca0820` (`Traffic` drop) and `0x2c9cb10` (`Compression` drop) on both normal and unwind paths.
4. **`node115-fp-i3911-traffic-drop-2abc8b0`** (`0x2abc8b0..0x2abc944`, `148 B`, `7` relocs) — `drop_in_place::<Traffic>` (`2x Arc<AtomicU64> + 1x Arc<Mutex<Instant>>`, verified to call 2 distinct `Arc::drop_slow` GOT slots).
5. **`node115-fp-i3911-compression-drop-2ab8d80`** (`0x2ab8d80..0x2ab8e14`, `148 B`, `7` relocs) — `drop_in_place::<Compression>` (`3x Arc<AtomicU64>`, verified to call 1 distinct `Arc::drop_slow` GOT slot).
6. **`node115-fp-i3911-traffic-drop-2ca0820`** (`0x2ca0820..0x2ca08b4`, `148 B`, `7` relocs) — `drop_in_place::<Traffic>` (CGU `0x2c9*`, callee of `0x2c9d280`).
7. **`node115-fp-i3911-compression-drop-2c9cb10`** (`0x2c9cb10..0x2c9cba4`, `148 B`, `7` relocs) — `drop_in_place::<Compression>` (CGU `0x2c9*`, callee of `0x2c9d280`).

### 2 Direct `vendored-crates` (`tokio 1.52.3`) Callees of `0x2b782e0` (`+254 B`, `0` non-relocation diffs)
8. **`node115-i3911-tokio-connect-drop-2a9e630`** (`0x2a9e630..0x2a9e6de`, `174 B`, `8` relocs) — `drop_in_place::<tokio::net::TcpStream::connect<SocketAddr>>`, called twice by `0x2b782e0`.
9. **`node115-i3911-tokio-tcpstream-drop-2ab8760`** (`0x2ab8760..0x2ab87b0`, `80 B`, `7` relocs) — `drop_in_place::<tokio::net::TcpStream>`, called by `0x2b782e0`.

## Call-Graph and Negative Controls

`rebuild.py --self-test` verifies:
- All 9 FDEs have `0` non-relocation byte diffs against `hl-node #115`.
- Exact target call-graph bindings (`0x2b782e0 -> {0x2b13800, 0x2a9e630 x2, 0x2ab8760}`, `0x2ab9750 -> {0x2abc8b0, 0x2ab8d80}`, `0x2c9d280 -> {0x2ca0820, 0x2c9cb10}`, plus GOT slot cardinality distinguishing 1-Arc-type `Compression` from 2-Arc-type `Traffic`).
- 1-bit flip on every unmasked byte rejected, `+8`-byte shift on every relocation slot rejected, and 1-byte truncation rejected on all 9 FDEs.

## Reproduction

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-i3911-stream-connect-and-drops/rebuild.py --self-test
(cd research/work-items/RE-012-i3911-stream-connect-and-drops && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_transport_i3911_stream_connect_and_drops_115.py
```
