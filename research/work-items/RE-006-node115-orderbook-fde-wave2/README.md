# RE-006-node115-orderbook-fde-wave2

- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Issue:** `orderbook` (GitHub Issue `#3915`)
- **Scope:** 21 complete, previously unregistered first-party `orderbook` `.eh_frame` FDEs (`+13,703 B`, `12,888/13,703 B` raw-equal, `0` non-relocation byte diffs, `0` extent mismatches) reconstructed cleanly with `rustc +1.95.0` (`lto = "thin"`, `overflow-checks = true`, `#![forbid(unsafe_code)]`, `0` `crates.io` registry entries in `harness/Cargo.lock`, verified under empty `CARGO_HOME`).
- **Execution Boundary:** Static ELF parsing and offline compilation only; `artifacts/node/115/hl-node` is never executed. No byte transplantation.

## Matched Families (21 FDEs / +13,703 B / 0 non-relocation diffs)

| Family | Writer | Node #115 VAs | Count | Bytes | Relocs/FDE |
|---|---|---|---:|---:|---:|
| `OrderSlab::serialize` | owned `Vec<u8>` (`+0x1b`) | `0x24043a0`, `0x2404640`, `0x4218340`, `0x42185e0`, `0x591d300`, `0x591d5a0` | 6 | 4,032 | 10 |
| `OrderSlab::serialize` | borrowed `&mut Vec<u8>` (`+0xb`) | `0x24040a0`, `0x2404220`, `0x42181c0`, `0x4218ab0`, `0x591d180`, `0x591d840` | 6 | 2,298 | 11 |
| `DbOrderWithPriority::serialize` | owned `Vec<u8>` (`+0x1b`) | `0x23f7170` | 1 | 594 | 8 |
| `DbOrderWithPriority::serialize` | borrowed `&mut Vec<u8>` (`+0xb`) | `0x23f73d0` | 1 | 493 | 10 |
| `TwapTracker::serialize` | owned `Vec<u8>` (`+0x1b`, local + ext `HybridMap`) | `0x2d296a0`, `0x38c8100`, `0x5a0c6a0` | 3 | 3,222 | 12 |
| `TwapTracker::serialize` | borrowed `&mut Vec<u8>` (`+0xb`, local + ext `HybridMap`) | `0x2d28e70`, `0x38c7bd0`, `0x38c8540`, `0x5a0d240` | 4 | 3,064 | 11 |

## Verification & Negative Controls

- Every PLT32 call relocation resolves directly to a valid `#115` `.eh_frame` FDE start, and every PC32 relocation resolves into `#115` `.rodata` covering expected wire keys (`dbOrder`, `priorityRate`, `running_heap`, `user_to_id_to_state`, `user_to_id_to_waiting`).
- 6/6 negative controls rejected by `verify.py --self-test`: byte-0 flip, wrong target SHA-256, shifted FDE start `+1`, dropped relocation, wrong expected `.rodata` string, corrupted `bodies_sha256`.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-006-node115-orderbook-fde-wave2/verify.py --self-test --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest -v tests/test_orderbook_fde_wave2_115.py
```
