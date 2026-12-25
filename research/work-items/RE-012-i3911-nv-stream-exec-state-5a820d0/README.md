# RE-012 · #3911 · `nv_stream_apply_execution_state` async receiver loop (`0x5a820d0`)

Target: Linux x86-64 **hl-node #115**, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`105,896,032` bytes).

## Scope & Findings

This packet clean-room reconstructs and verifies the previously uncovered Node #115 `.eh_frame` FDE
at **`0x5a820d0..0x5a82666` (`1,430 B`)** — the smallest of the 18 remaining multi-component
`net_utils`-referencing FDEs in `research/work-items/RE-001-node115-fde-component-ownership/location-functions.tsv`
(`node-runtime,transport`), referencing both `node/src/nv_stream.rs:183:93` (`0x64b91c8`) and
`net_utils/src/channel.rs:97:47` (`0x64bb1e8`).

- **Window ID:** `node115-fp-transport-nv-stream-exec-state-5a820d0` (`0x5a820d0..0x5a82666`, **`1,430 B`**)
- **Semantics established directly from `#115` disassembly & verified by exact rebuild:**
  - `async move` future (`96 B` coroutine state, outer discriminant at `+0x58`) capturing a 32-byte
    metered `net_utils::channel::Receiver<PeerView>` (`UnboundedReceiver<PeerView>` + `Arc<AtomicUsize>`
    + `&'static str`) at `+0x00` and `Arc<parking_lot::Mutex<State>>` at `+0x20`.
  - Awaits `rx.recv().await` (`net_utils/src/channel.rs:97:47`), preserving the whole `Option<PeerView>`
    (`176 B`, `Vec` `Cap` niche at `+0x00`, `0xa8` tail copies) across the `if item.is_some()` check
    that decrements `pending` (`lock dec [rax+0x10]`), with Tokio coop TLS budget (`gottpoff-ie-le`)
    and inlined `register_waker` -> `tokio::runtime::context::defer` (`Location("tokio/src/task/coop/mod.rs")`).
  - For each received `PeerView`, acquires `parking_lot::Mutex<State>`, calls out-of-line `merge_rounds`
    (`&mut state.rounds`, `&update.rounds`) and `merge_stakes` (`&mut state.stakes`, `&update.stakes`),
    updates `if update.execution >= state.execution { state.execution = update.execution; }`, explicitly
    releases `drop(guard)` before dropping `PeerView` outside the lock, and on channel closure drops
    `Receiver<PeerView>` and `Arc<Mutex<State>>`.
- **Byte & Unwind Verification (`rustc 1.95.0 (59807616e 2026-04-14)`, `--offline --locked`, empty `CARGO_HOME`):**
  - **Extent:** `1,430 / 1,430 B` (deterministic bit-identical double-build)
  - **Raw-equal bytes:** `1,256 / 1,430 B` (`87.83%`)
  - **Non-relocation bytes:** `1,213 / 1,213 B` (**`0` non-relocation differences**, `relocation_qualified: true`)
  - **Unwind (`tools/unwind_compare_115.py`):** `cause=equal`, `differences=[]` (identical CFA
    instructions + identical personality + all **`22 / 22` LSDA call sites** and filters exact).
  - **Negative controls:** 2 compiled source controls (`ctl_question_mark_recv`, `ctl_cmov_max`) and
    8 non-relocation single-byte flip controls all rejected.
  - **Runtime unit tests:** `cargo +1.95.0 test --release --offline --locked` (`2/2` PASS) verifying
    `PeerView`/`Receiver`/`State` offsets and live Tokio async channel delivery, `pending` decrement,
    `L1Map` merge + >30 eviction, duplicate-round retention, and monotonic execution update.
- **Hygiene:** `#![forbid(unsafe_code)]` on all 6 crate root/source files, 100% repo-vendored crates
  (zero network access, empty `CARGO_HOME`), zero live overlaps in `research/byte-windows.json`.

## Reproduce

```sh
(cd research/work-items/RE-012-i3911-nv-stream-exec-state-5a820d0 && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-012-i3911-nv-stream-exec-state-5a820d0/verify.py --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_transport_i3911_nv_stream_exec_state_5a820d0_115.py
```
