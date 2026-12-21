# RE-011 #3917: Node #115 Bridge Statistics Twins (`0x5afedf0`, `0x5aff7c0`) Emulation & Reconstruction

- **Issue**: Part of `#3917` (`bridge`, `[hard]` Core Functions — Bridge statistics twins)
- **Target ELF**: `artifacts/node/115/hl-node` (Linux x86-64; **never executed** — read as ELF bytes and interpreted offline via `tools/x86_115.py`)
- **Target SHA-256**: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Reconstruction**: [`src/bridge/src/stats.rs`](../../../src/bridge/src/stats.rs) (exported from [`src/bridge/src/lib.rs`](../../../src/bridge/src/lib.rs), `#![forbid(unsafe_code)]`, `0` new external crates)
- **Differential Rust tests**: [`src/bridge/tests/bridge_stats_emulation_115.rs`](../../../src/bridge/tests/bridge_stats_emulation_115.rs)

## Summary

Full offline x86-64 emulation of both `#115` bridge statistics twins (`0x5afedf0` and `0x5aff7c0`, `2,509 B` / `518` instructions each) plus their native SipHash-1-3 (`0x4ef4560`, `0x4ecead0`), hashbrown `RawTable::find` (`0x4eff000`), and `BTreeSet` teardown (`0x51dc470`, `0x5242510`) callees proves that both FDEs are monomorphizations of the same generic `l1/src/bridge2.rs:477` deposit-validator statistics update function.

The two twins differ in `60` raw bytes across `28` instructions: `23` position/RIP-relative/call-displacement instructions (including the sibling `SmallMap::retain` closure monomorph `0x4de2a50` vs `0x4de15e0`) and `5` instructions addressing the 4th-argument context's `IndexMap<H160, Val>` field at `ctx + 0x14d8` (Twin A: `+0x14e0/+0x14e8/+0x14f0/+0x1510/+0x1518`, called from `0x54b3e09` inside `0x54a9c70`) versus `ctx + 0x968` (Twin B: `+0x970/+0x978/+0x980/+0x9a0/+0x9a8`, called from `0x54c03d3` inside `0x54b66b0`).

## Exact Semantics Proven by Emulation

1. **Pre-loop `dvs` prune (`0x4de2a50` / `0x4de15e0`)**: Calls `SmallMap::<[u8; 20], DvsValue>::retain` on `Bridge2 +0x180` (`dvs`) against `all_members` (`*arg.0`) **before** popping from `dvp`, pruning stale members even when `0` pending deposits have matured.
2. **Matured `dvp` loop (`0x57f2610`)**: Loops calling `0x57f2610(&mut slot, &mut self.dvp, &self.dvpd, cur_time)` (`Bridge2 +0x60` and `+0x1c0`). `None` is encoded as niche byte `6` at `+0x48` of the 80-byte `Option<(BridgeTime, EthEventId)>` slot (since `Node115BridgeEvent` has tags `0..=5`).
3. **Deposit vote lookup & unconditional `lfd` update (`0x53758a0`)**: Copies the 64-byte `EthEventId` and calls `0x53758a0` on `Bridge2 +0x18` (`eth_id_to_deposit_votes`) with `#[track_caller]` location `0x64bc8a8` (`l1/src/bridge2.rs:477:60`). **Unconditionally** writes the 12-byte timestamp `ts` into `Bridge2 +0x1d8` (`lfd`) before checking whether `0x53758a0` returned `Some(signers)` or `None`.
4. **Signer context counter decrement (Loop 1)**: When `Some(signers)` is returned, iterates `signers: BTreeSet<[u8; 20]>` in-order (with LLVM 8x-unrolled leftmost descent loops for heights `>= 8`):
   - `entries.len == 0`: skip.
   - `entries.len == 1`: inline 20-byte SIMD equality check (`movdqu` + `movd` + `pcmpeqb` + `pand` + `pmovmskb` + `cmp $0xffff`).
   - `entries.len >= 2`: native SipHash-1-3 (`0x4ef4560` -> `0x4ecead0`) + hashbrown `RawTable::find` (`0x4eff000`, `0x60`-byte bucket stride, key at `+0x48`, bounds check `idx < entries.len` with panic location `z_vendor/indexmap/src/map.rs:820:30`).
   - On hit: saturating-subtracts `2` (`sub $0x2, %rcx; mov $0, %edx; cmovae %rcx, %rdx`) from the `u64` counter at bucket `+0x10`.
5. **Active member `dvs` update (Loop 2)**: Iterates `all_members: BTreeSet<[u8; 20]>` in-order; for each address `addr`:
   - Calls `0x4dc7930` (`SmallMap::entry`) + `0x4da4470` (`Entry::or_default`) on `Bridge2 +0x180`, yielding `&mut DvsValue` (`nv` `+0x00`, `ne` `+0x08`, `ms` `+0x10..+0x1c`).
   - `ne = ne.saturating_add(1)` unconditionally (`cmove $0xffffffffffffffff`).
   - Searches `signers` via inlined B-tree search using GOT `memcmp` (`0x64dfb50`, length `20`):
     - If present: `nv = nv.saturating_add(1)` and clears `ms` to `None` (`movl $0x0, 0x10(%rdx)`).
     - If absent: writes `ts` into `ms` **only** when `ms.is_none()` (`cmpl $0x0, 0x10(%rdx); jne`); an existing `Some(prev_ts)` is preserved.
6. **`signers` teardown (`0x51dc470`)**: Consumes `signers` through native `BTreeSet::IntoIter::dying_next`, freeing every leaf (`0xe8` B) and internal (`0x148` B) node via `0x64df4a0` (`sdallocx` -> `0x635de30`) with zero leaks.

## Verified `.eh_frame` FDEs (`tools/x86_115.py` + GNU `readelf -wf`)

| FDE Start | FDE End (half-open) | Size (B) | Executed Natively | Role |
| --- | --- | ---: | :---: | --- |
| `0x5afedf0` | `0x5aff7bd` | 2,509 | Yes (`464/464` reachable insns) | Bridge statistics Twin A (`ctx + 0x14d8`) |
| `0x5aff7c0` | `0x5b0018d` | 2,509 | Yes (`464/464` reachable insns) | Bridge statistics Twin B (`ctx + 0x968`) |
| `0x4ef4560` | `0x4ef46cb` | 363 | Yes | `IndexMap` SipHash-1-3 over `H160` (`[u8; 20]`) |
| `0x4ecead0` | `0x4ececa7` | 471 | Yes | `SipHasher13::write` |
| `0x4eff000` | `0x4eff13c` | 316 | Yes | hashbrown `RawTable::find` for `IndexMap<H160, Val>` |
| `0x51dc470` | `0x51dc81a` | 938 | Yes | `BTreeSet::<H160>::IntoIter::dying_next` |
| `0x5242510` | `0x524259b` | 139 | Yes (unwind check) | `drop_in_place::<BTreeSet<H160>>` |
| `0x4de2a50` | `0x4de2df9` | 937 | Boundary hook + diff | `SmallMap::<H160, DvsValue>::retain` (Twin A) |
| `0x4de15e0` | `0x4de1989` | 937 | Boundary hook + diff | `SmallMap::<H160, DvsValue>::retain` (Twin B) |
| `0x57f2610` | `0x57f2826` | 534 | Boundary hook | `Bridge2::pop_matured_dvp` |
| `0x53758a0` | `0x5375f9c` | 1,788 | Boundary hook | `DepositTracker::take_matured_signers` |
| `0x4dc7930` | `0x4dc7d7f` | 1,103 | Boundary hook | `SmallMap::<H160, DvsValue>::entry` |
| `0x4da4470` | `0x4da4591` | 289 | Boundary hook | `SmallMap::Entry::or_default` |
| `0x54a9c70` | `0x54b66a2` | 51,762 | Static anchor | Twin A caller (call site `0x54b3e09`) |
| `0x54b66b0` | `0x54c2ae8` | 50,232 | Static anchor | Twin B caller (call site `0x54c03d3`) |

## Instruction Coverage Breakdown (Each Twin: `518` Total Instructions)

- `464 / 464` (`100.0%`) reachable normal-path instructions executed in Twin A (`0x5afedf0`) and `464 / 464` (`100.0%`) in Twin B (`0x5aff7c0`) across `34` vectors (`57,170` total interpreted instructions), including B-tree heights `0, 1, 2, 8, 9` exercising both remainder and 8x-unrolled descent/ascent loops.
- `25` alignment padding instructions (`nop` / `66 90`).
- `24` cold panic/unwind instructions (`0x5aff2a3` bounds-panic jump + `0x5aff758..0x5aff7bd` tail in Twin A; `+0x9d0` in Twin B), with both the hashbrown (`0x649e948`) and twin (`0x649e930`) bounds-check panics and native unwind cleanup (`0x5242510`) independently verified.
- `5` provably-unreachable invariant-guarded jumps (`0x5aff0f4`, `0x5aff2cf`, `0x5aff444`, `0x5aff68d`, `0x5aff69f` in Twin A; `+0x9d0` in Twin B): two unreachable empty-leaf guards and three LLVM mod-8 unroll guards where `count != 0 && (count & 7) == 0` implies `count >= 8`.

## Verification Metrics

- **Vectors**: `34` (`17` Twin A + `17` Twin B), `vectors.jsonl` SHA-256 `8273d941d5425fdaef90a88ccaf9e9fcaac0977e485b6a336d83158ebed29c8b`
- **Caller-buffer poison independence**: verified identical outputs under `0xA5`, `0x00`, and `0xCC` fills on both Twin A and Twin B
- **ELF mutants**: `14/14` KILLED purely semantically (`fault_kills=0`, `objdump_verified=14/14`)
- **Isolated Rust mutants**: `10/10` KILLED (`rc == 101` and `"test result: FAILED."`)
- **`-O` guard**: `python3 -O verify.py --check` exits non-zero

## Reproduce

```sh
export PATH="/opt/homebrew/opt/binutils/bin:$PATH"
p=research/work-items/RE-011-i3917-bridge-stats-emulation-115
python3 -Bu "$p/verify.py" --check | diff -u "$p/offline.log" -
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
! python3 -O "$p/verify.py" --check >/dev/null 2>&1
cargo test --manifest-path src/bridge/Cargo.toml --offline --locked
cargo test --manifest-path src/bridge/Cargo.toml --release --offline --locked
cargo clippy --manifest-path src/bridge/Cargo.toml --offline --locked --no-deps --all-targets
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path src/bridge/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```
