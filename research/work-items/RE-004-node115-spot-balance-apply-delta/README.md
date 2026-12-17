# RE-004: node 115 spot balance apply-delta 0x3bfa910 (761 B), partial reconstruction

Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: `assets` (RE-004, issue 3908). FDE `0x3bfa910..0x3bfac09` is in the assets closure list
(`RE-004-node115-assets-closure/records.json`, files `l1/src/qtys/impl_wei.rs`, `l1/src/qtys/mod.rs`).
RE-007 (`RE-007-node115-spot-clearinghouse-accounting`) describes the same FDE behaviourally as
`SpotBalance::apply_delta`.

## Result: partial (no window registered)

| FDE | Target bytes | Model bytes | Raw equal | Relocation-qualified | Residual |
| --- | ---: | ---: | ---: | --- | --- |
| `0x3bfa910..0x3bfac09` | 761 | 761 | 665 | no | 2 cold tail blocks in the opposite order |

The model in `harness/` compiles to a 761-byte function whose 189 instructions are the same as the
target after masking immediates and addresses, except that the target places the
`panic_const_sub_overflow` block (`lea rdi` + GOT call, 13 bytes) before the credit-side quantity
alert block, and the model places it after. That shifts 26 bytes and the branch displacements that
reach them (29 non-relocation difference bytes). Because the bytes differ, this packet does **not**
add a byte window; no registered node 115 window overlaps this extent at the time of writing.
Every number above is in `offline.log` (`compare.py` output).

## Observations (from the target bytes)

- Arguments: `rdi` clearinghouse state, `rsi` pointer to the 20-byte user address, `rdx` token,
  `ecx` debit flag (spilled as a dword, tested as a byte), `r8` amount, `r9` price (zero = none).
- `IndexMap<Address, _>` at state +0x370 (entries +0x370, indices +0x388, hasher +0x3a8/+0x3b0):
  `IndexMap::hash` 0x4717440 hashes the caller's key in place (one 20-byte SipHash `write`
  0x45927a0), `RawTable::find` 0x3ee69c0, out-of-line `Entry::or_default` 0x4717fb0
  (0x70-byte buckets, 80-byte default value).
- Per-token map: `entry` 0x3ccabb0 and `or_default` 0x3f16820 (both out of line), returning a
  balance `{ total +0, hold +8, entry_ntl +0x10 }`.
- Debit: `total - amount` with an overflow panic (Location 0x6476690,
  `l1/src/spot_clearinghouse/types.rs:159:50`), then `hold -= amount` saturating at 0 with the alert
  call (GOT 0x64e4ea8, `edi = 0`, Location 0x6487478 `l1/src/qtys/impl_wei.rs:6:1`).
- Credit: call 0x3c003c0(state +0x590, user, token), then `total += amount` saturating with the alert
  (Location 0x6487460 `l1/src/qtys/mod.rs:835:1`).
- If price != 0 and token != 0: debit with `entry_ntl == 0` sets it to
  `0x434f660(old.saturating_sub(amount), token, px, state +0x10).unwrap_or(0)`; debit with
  `entry_ntl < u64::MAX / 100` (0x028f5c28f5c28f5c) scales it by `new / old` in f64 (0.0 when old is 0),
  maps non-finite values to 0.0 and values above 2^63 (0x459360) to 2^63, converts with a saturating
  `as i64` (0x458e50) and takes `max(0)`; credit adds
  `0x434f660(if entry_ntl == 0 { amount.checked_add(old).unwrap_or(amount) } else { amount }, ..)`
  with `checked_add`, storing only on success.

## Inferences (what the model needed, each confirmed by a build diff)

- The user is taken by reference and the address `Hash` impl is inlined into `IndexMap::hash`;
  without the inline hint the model copies the key first (negative control 2: 793 B).
- The credit quantity is `amount.checked_add(old)`: with `old.checked_add(amount)` LLVM keeps a
  branch instead of the `umax` form and register allocation changes (negative control 1: 763 B).
- The price check is in the caller and the token check inside a `SpotBalance` helper, with the
  debit and credit notional updates in two further helpers. With both checks in one function
  JumpThreading duplicates the merged check and re-specialises the debit flag; with a single
  helper the block order turns `cmp rax,1` / `jae` into `test al,1` / `ja`.
- The f64 clamp is an explicit `if x > C { C } else { x }` (`f64::min` emits `minsd`).

## Unknowns

- What orders the panic block before the credit alert block. Tried without effect: swapped arms,
  an enum flag with `if let` / `match`, debit as a `SpotBalance` method, two-stage `if`s, MIR-inlined
  `add_assign`, `cold_path` in the alert arm. A `#[cold]` alert also moves the debit alert out of
  line, which the target does not do.
- The real map types behind 0x3ccabb0 / 0x3c003c0 (both test an `isize::MIN` niche and `len < 0x20`,
  so a small vector/map hybrid) and the real body of 0x434f660 (stubbed here).

## Reproduce

```
CARGO_TARGET_DIR=/tmp/sbad RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release \
  --target x86_64-unknown-linux-gnu --offline --locked \
  --manifest-path research/work-items/RE-004-node115-spot-balance-apply-delta/harness/Cargo.toml
python3 research/work-items/RE-004-node115-spot-balance-apply-delta/compare.py \
  /tmp/sbad/x86_64-unknown-linux-gnu/release/deps
```
