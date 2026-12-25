# RE-008 #3919: Node #115 Question Settlement Triplet (`0x55d46f0`, `0x55d5540`, `0x2c5be90`) Emulation & Reconstruction

- **Issue**: Part of `#3919` (`exchange`, Question Settlement Triplet — `3 × 3,658 B = 10,974 B`)
- **Target ELF**: `artifacts/node/115/hl-node` (Linux x86-64; **never executed** — read as ELF bytes and interpreted offline via `tools/x86_115.py`)
- **Target SHA-256**: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Reconstruction**: [`src/exchange/src/question_settlement.rs`](../../../src/exchange/src/question_settlement.rs) (exported from [`src/exchange/src/lib.rs`](../../../src/exchange/src/lib.rs), `#![forbid(unsafe_code)]`, `0` new external crates)
- **Differential Rust tests**: [`src/exchange/tests/question_settlement_triplet_115.rs`](../../../src/exchange/tests/question_settlement_triplet_115.rs)

## Summary

Full offline x86-64 emulation of all three `#115` question-settlement triplet copies (`0x55d46f0`, `0x55d5540`, `0x2c5be90`; `3,658 B` / `810` decoded instructions each, `10,974 B` total) plus all `13` native helper FDEs (SipHash-1-3 `0x47172c0` / `0x45927a0`, hashbrown `RawTable::find` `0x3ed2b10`, `BTreeMap::IntoIter::dying_next` `0x51e06d0` / `0x2444fa0`, settlement `Vec` collector `0x5b82340` / `0x2345e90` + Copy C `Chain::fold` `0x2b7f3a0` / `0x2829160`, `vec::IntoIter` teardown `0x59d4520` / `0x2826f20`, and `RawVec::grow_one` `0x59624d0` / `0x5963650`) proves that all three FDEs are structurally identical monomorphizations of the same question-settlement routine across the three exchange `settle_outcome` instantiations.

Across all `810` decoded instructions, Copy A, Copy B, and Copy C have **zero** structural differences: every one of the `51` differing instructions (`102` raw differing bytes A vs B; `191` raw differing bytes A vs C and B vs C) is a `call` target or RIP-relative displacement. Copy A and Copy B share `.rodata` strings at `0x92a433..0x92a50a` and A/B helper FDEs while calling distinct `settle_outcome` bodies (`0x55d4420` vs `0x55d4150`) at `+0xb07`; Copy C carries byte-identical `.rodata` strings at `0x60e819..0x60e8f0`, sibling CGU helpers, and calls `settle_outcome` `0x2c5bac0` at `+0xb07`.

## Exact Semantics Proven by Emulation

1. **Question lookup (`exchange + 0x1b0`, `IndexMap<u64, Question>`)**:
   - `entries.len == 0`: missing question.
   - `entries.len == 1`: inline key compare at `bucket + 0x70` (`0x78`-byte bucket stride).
   - `entries.len >= 2`: native SipHash-1-3 (`0x47172c0` -> `0x45927a0` with `k0` at `+0x1e8`, `k1` at `+0x1f0`) + hashbrown `RawTable::find` (`0x3ed2b10`) + bounds check (`idx < entries.len`, panic location `0x6493b30` `z_vendor/indexmap/src/map.rs:762:26`).
   - On miss: drops owned `SmallMap<u64, (f64, String)>` (`VecDeque` ring slices or `BTreeMap` nodes) with zero leaks and writes `out[0..2] = 0x193`, `out[2] = 0x08`.
2. **Per-entry validation over `SmallMap<u64, (f64, String)>` (`r8`)**:
   - Consumes `SmallMap::Small(VecDeque)` in ring order or `SmallMap::Large(BTreeMap)` in ascending `u64` key order (`0x51e06d0` / `0x2444fa0`).
   - Searches `question.remaining_outcomes: BTreeSet<u64>` (`bucket + 0x38..+0x50`) inline; any missing `outcome_id` frees all owned state and returns tag `0x191`, `"invalid question settlement outcome"` (`0x23` B).
   - Compares `fraction` against `1.0` (`0x4592b0`) via `ucomisd` + `jne` + `jp` (rejecting `NaN`): if `== 1.0`, rejects a second winner with tag `0x191`, `"invalid question settlement fraction"` (`0x24` B); otherwise stores `winner = Some((outcome_id, description))`.
   - Compares `fraction` against `0.0` via `xorpd` + `ucomisd` + `jne` + `jp` (matching both `+0.0` and `-0.0` while rejecting `NaN` and all other values): pushes `(outcome_id, description)` to `losers: Vec<(u64, String)>` (growing via GOT `0x64e7df0` -> `0x59624d0`); any other value returns tag `0x191`, `"question outcomes must be settled to exactly 0 or 1"` (`0x33` B).
3. **Post-loop completeness checks**:
   - Missing winner (`winner.is_none()`): frees `losers` and returns tag `0x191`, `"question settlement must have a winner"` (`0x26` B).
   - Count mismatch (`losers.len() + 1 != question.remaining_outcomes.len()`): frees `winner` and `losers` and returns tag `0x191`, `"question settlement must include all remaining outcomes"` (`0x37` B).
4. **Canonical loser-first settlement & 112-byte error forwarding**:
   - Collects `losers` mapped to canonical `+0.0` (`0x0000_0000_0000_0000`, normalizing `-0.0` inputs to `+0.0`) **first** in input iteration order, followed by the single `winner` at `1.0` (`0x3ff0_0000_0000_0000`) **last** (`0x5b82340` in A/B; `0x2345e90` -> `0x2b7f3a0` in C).
   - Invokes per-copy `settle_outcome(out, exchange, user_ctx, outcome_id, fraction, &mut description)` (`0x55d4420` / `0x55d4150` / `0x2c5bac0`) in that exact order.
   - Any non-`0x1a2` return immediately copies all `112` bytes (`0x70`) verbatim into caller `out`, drops remaining unsettled `to_settle` elements via `0x59d4520` / `0x2826f20`, and returns.
   - When every call returns `0x1a2`, frees the `to_settle` buffer and writes `out[0..2] = 0x1a2` (`Ok(())`).

## Verified `.eh_frame` FDEs (`28` total — `tools/x86_115.py` + GNU `readelf -wf`)

| FDE Start | FDE End (half-open) | Size (B) | Executed Natively | Role |
| --- | --- | ---: | :---: | --- |
| `0x55d46f0` | `0x55d553a` | 3,658 | Yes (`659/659` reachable) | Question settlement Copy A |
| `0x55d5540` | `0x55d638a` | 3,658 | Yes (`659/659` reachable) | Question settlement Copy B |
| `0x2c5be90` | `0x2c5ccda` | 3,658 | Yes (`659/659` reachable) | Question settlement Copy C |
| `0x47172c0` | `0x4717433` | 371 | Yes | `IndexMap` SipHash-1-3 over `u64` |
| `0x45927a0` | `0x4592977` | 471 | Yes | `SipHasher13::write` |
| `0x3ed2b10` | `0x3ed2c04` | 244 | Yes | hashbrown `RawTable::find` for `IndexMap<u64, Question>` |
| `0x51e06d0` | `0x51e0a7a` | 938 | Yes | `BTreeMap::<u64, (f64, String)>::IntoIter::dying_next` (A/B) |
| `0x2444fa0` | `0x244534a` | 938 | Yes | `BTreeMap::<u64, (f64, String)>::IntoIter::dying_next` (C) |
| `0x5b82340` | `0x5b825f8` | 696 | Yes | `Vec::from_iter(losers.chain(once(winner)))` (A/B) |
| `0x2345e90` | `0x234614d` | 701 | Yes | `Vec::from_iter(losers.chain(once(winner)))` (C) |
| `0x2b7f3a0` | `0x2b7f4dc` | 316 | Yes | `Chain::fold(losers, once(winner))` (C) |
| `0x2829160` | `0x28291db` | 123 | Yes | `drop_in_place::<vec::IntoIter<(u64, String)>>` (C) |
| `0x59d4520` | `0x59d45af` | 143 | Yes | `drop_in_place::<vec::IntoIter<(u64, f64, String)>>` (A/B) |
| `0x2826f20` | `0x2826faf` | 143 | Yes | `drop_in_place::<vec::IntoIter<(u64, f64, String)>>` (C) |
| `0x59624d0` | `0x5962534` | 100 | Yes | `RawVec::<(u64, String)>::grow_one` |
| `0x5963650` | `0x5963739` | 233 | Yes | `RawVecInner::grow_amortized` |
| `0x56285c0` | `0x56287b4` | 500 | Yes (unwind check) | `drop_in_place::<SmallMap<u64, (f64, String)>>` (A/B) |
| `0x2c8c8d0` | `0x2c8cac4` | 500 | Yes (unwind check) | `drop_in_place::<SmallMap<u64, (f64, String)>>` (C) |
| `0x5629120` | `0x56292d1` | 433 | Static anchor | `drop_in_place::<SmallMapIntoIter>` (A/B) |
| `0x2c8cfb0` | `0x2c8d161` | 433 | Static anchor | `drop_in_place::<SmallMapIntoIter>` (C) |
| `0x5625490` | `0x5625508` | 120 | Yes (unwind check) | `drop_in_place::<Vec<(u64, String)>>` (A/B) |
| `0x2c893c0` | `0x2c89438` | 120 | Yes (unwind check) | `drop_in_place::<Vec<(u64, String)>>` (C) |
| `0x55d4420` | `0x55d46e2` | 706 | Boundary hook | `settle_outcome` (Copy A) |
| `0x55d4150` | `0x55d4412` | 706 | Boundary hook | `settle_outcome` (Copy B) |
| `0x2c5bac0` | `0x2c5be8e` | 974 | Boundary hook | `settle_outcome` (Copy C) |
| `0x55d1ff0` | `0x55d4150` | 8,544 | Static anchor | Enclosing handler Copy A (call site `0x55d3e67`) |
| `0x55cfe90` | `0x55d1ff0` | 8,544 | Static anchor | Enclosing handler Copy B (call site `0x55d1d07`) |
| `0x2c59960` | `0x2c5bac0` | 8,544 | Static anchor | Enclosing handler Copy C (call site `0x2c5b7d7`) |

## Instruction Coverage Breakdown (Each Copy: `810` Decoded Instructions)

- `659 / 659` (`100.0%`) reachable normal-path instructions executed in **each** of Copy A (`0x55d46f0`), Copy B (`0x55d5540`), and Copy C (`0x2c5be90`) across `72` vectors (`42,049` interpreted instructions, `0` heap leaks).
- `17` alignment padding `nop` instructions.
- `44` cold panic/unwind tail instructions (`+0xda3..+0xe4a`), with hashbrown OOB panic (`0x647a850`), triplet OOB panic (`0x6493b30`, A+B+C), and native unwind drop glue (`0x56285c0`, `0x5625490`, `0x2c8c8d0`, `0x2c893c0`) independently exercised.
- `90` provably-unreachable Rust `UsizeNoHighBit` niche-impossibility instructions (`[+0x77b, +0x820)`, `[+0xc54, +0xca4)`, `[+0x955, +0x9a4)`, `[+0xca4, +0xca9)`, `[+0xccf, +0xd0c)`), reachable only if a valid `String::capacity()` equaled `0x8000_0000_0000_0000`.

## Verification Metrics

- **Vectors**: `72` (`24` Copy A + `24` Copy B + `24` Copy C), `vectors.jsonl` SHA-256 `63584799f1faf4f4c8013058dd74db6b248da13e38077c5f07a23817d5d6062a`
- **Caller-buffer poison independence**: verified identical outputs under `0xA5`, `0x00`, and `0xCC` fills across ALL `72/72` vectors on Copy A, Copy B, and Copy C
- **ELF mutants**: `19/19` KILLED purely semantically (`fault_kills=0`, `objdump_verified=19/19`)
- **Isolated Rust mutants**: `12/12` KILLED (`rc == 101` and `"test result: FAILED."`)
- **`-O` guard**: `python3 -O verify.py --check` exits non-zero

## Reproduce

```sh
export PATH="/opt/homebrew/opt/binutils/bin:$PATH"
p=research/work-items/RE-008-i3919-question-settlement-triplet-115
python3 -Bu "$p/verify.py" --check | diff -u "$p/offline.log" -
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
! python3 -O "$p/verify.py" --check >/dev/null 2>&1
rustfmt --edition 2024 --check src/exchange/src/question_settlement.rs src/exchange/tests/question_settlement_triplet_115.rs
rustfmt --edition 2024 --check < src/exchange/src/lib.rs >/dev/null
cargo test --manifest-path src/exchange/Cargo.toml --offline --locked
cargo test --manifest-path src/exchange/Cargo.toml --release --offline --locked
cargo clippy --manifest-path src/exchange/Cargo.toml --offline --locked --no-deps --all-targets
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path src/exchange/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```
