# RE-002-i3929-hyper-fork-patch-emulation

Live `tools/x86_115.py` differential machine-code emulation and complete semantic recovery of **`z_forks/hyper-fork`'s `+31`-line custom private patch** in Linux x86-64 `hl-node #115` for GitHub Issue `#3929` (`RR-02`).

- **Target artifact:** `artifacts/node/115/hl-node` (105,896,032 B, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Method:** Static ELF authentication + live `tools/x86_115.py` x86-64 instruction interpretation (captured binary is **never executed**). Zero external `crates.io` dependencies.

## Complete Recovered Semantics of `z_forks/hyper-fork`'s `+31`-Line Private Patch

Upstream `hyper 0.14.16` `src/client/connect/http.rs` was patched in `z_forks/hyper-fork` with a per-URL socket-address override map (`url_to_socket_addr: Option<BTreeMap<String, SocketAddr>>` at `HttpConfig + 0x20`, leaf node `0x278` B with `vals: [SocketAddr; 11]` at `0x000..0x160`, `parent` at `0x160`, `keys: [String; 11]` at `0x168..0x270`, `len: u16` at `0x272`):

1. **Patch Anchor #1 — `ConnectingTcp::new` (`0x2e7c100..0x2e7d609`, `z_forks/hyper-fork/src/client/connect/http.rs:494:21`, 24 emulated vectors):**
   - Initializes `matching_url: Option<&str> = None` and `override_addr: Option<SocketAddr> = None` (`tag = 2`).
   - If `config.url_to_socket_addr` is `Some(map)` (`cmpl $1, 0x20(%rcx)`), iterates every `(pattern, addr)` entry in the `BTreeMap<String, SocketAddr>` and evaluates `dst_url.contains(pattern)` (including live `#115` `0x2e7c000` Two-Way searcher, empty-pattern fast path, 1-byte short/long scan, equal-length `bcmp`, and UTF-8 multi-byte boundaries).
   - If **two or more** patterns match `dst_url` (`0x2e7ceb0`), panics via `0x64df6b8` with format template `0x44be0e` (`"two matching urls {} {} {}"`) and `Location` `0x645a110` (`z_forks/hyper-fork/src/client/connect/http.rs:494:21`).
   - Otherwise passes `&override_addr` (`%r9`) into `ConnectingTcpRemote::new` (`0x2e7d9e0`).
2. **Patch Anchor #2 — `ConnectingTcpRemote::connect` state 0 (`0x15aeae0..0x15af9cc`, `z_forks/hyper-fork/src/client/connect/http.rs:558:85`, 12 emulated vectors):**
   - Checks `self.override_addr` (`cmpw $2, 0x28(%r14)` at `0x15aeb38`).
   - When `Some(addr)` (`0 = V4`, `1 = V6`): prints format template `0x44e4d0` (`"hyper-fork only trying {} on {}\n"`) via `std::io::stdio::_print` (`0x64e0ae8`), allocates a 32-byte (`0x20`) 1-element `Vec<SocketAddr>` (raising `handle_alloc_error(4, 32)` on OOM), copies `addr`, replaces the DNS-resolved `SocketAddrs` slice (`len = 1, cap = 1`), and jumps to `0x15aed6f` to connect exclusively to `addr`.
   - When `None` (`tag == 2`): skips printing, copies all non-sentinel DNS `SocketAddr` entries from `0x50..0x60(%r14)` (growing the `Vec` via `0x64e1498`), and enters `0x15aed6f` (non-empty) or `0x15af363` (empty DNS list).

## Verification & Negative Controls

- **36/36 live emulated `#115` differential vectors match** (`24` on `0x2e7c100` + `12` on `0x15aeae0`), preserved in `vectors.tsv`.
- **9/9 single-byte `#115` `.text` mutation negative controls** alter observed outputs (`0x2e7c144`, `0x2e7ceb7`, `0x2e7cebf`, `0x2e7c3e8`, `0x15aeb3d`, `0x15aeb3f`, `0x15aeca5`, `0x15aed1b`, `0x15aeccc`).

## Reproduce

```sh
python3 research/work-items/RE-002-i3929-hyper-fork-patch-emulation/emulate.py
python3 -m unittest -v tests/test_hyper_fork_patch_emulation_115.py
```
