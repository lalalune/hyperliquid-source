# RE-004: node 115 spot balance apply-delta 0x3bfa910 (761 B): relocation-qualified complete-FDE match

Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: `assets` (RE-004, issue 3908). FDE `0x3bfa910..0x3bfac09` is in the assets closure list
(`RE-004-node115-assets-closure/records.json`, files `l1/src/qtys/impl_wei.rs`, `l1/src/qtys/mod.rs`).
RE-007 (`RE-007-node115-spot-clearinghouse-accounting`) describes the same FDE behaviourally as
`SpotBalance::apply_delta`.

## Result: relocation-qualified match (one new window)

| FDE | Target bytes | Model bytes | Raw equal | Relocation-qualified | Non-relocation differences |
| --- | ---: | ---: | ---: | --- | ---: |
| `0x3bfa910..0x3bfac09` | 761 | 761 | 694 | yes | 0 |

New window `node115-re004-apply-delta-assets-3bfa910` (not registered before: `census.py --generate`
refuses extents that overlap any other node 115 window). `census.py --verify --rebuild` rebuilds
`harness/` offline and requires the committed `bodies.bin` byte for byte. Raw run: `offline.log`.

The step from the earlier partial model (665 raw equal, two cold tail blocks swapped) is one line:
the debit total is `checked_sub(..).unwrap()`, not a plain `-`. `got_unwrap.py` shows that the GOT
slot 0x64df830 called with only a Location (0x6476690, `types.rs:159:50`) resolves to 0x1680c10,
which passes the 43-byte message "called `Option::unwrap()` on a `None` value", so it is
`Option::unwrap_failed`, not `panic_const_sub_overflow`. Relocation masking hid the difference in
the callee. The unwrap changes the branch weights, and with them the order in which
MachineBlockPlacement emits the leftover cold blocks. The negative control at the end of
`offline.log` (the plain `-` in a copy of the harness) gives back the old 665-byte /
29-difference result.

re.py` output).

## Observations (from the target bytes)

- Arguments: `rdi` clearinghouse state, `rsi` pointer to the 20-byte user address, `rdx` token,
  `ecx` debit flag (spilled as a dword, tested as a byte), `r8` amount, `r9` price (zero = none).
- `IndexMap<Address, _>` at state +0x370 (entries +0x370, indices +0x388, hasher +0x3a8/+0x3b0):
  `IndexMap::hash` 0x4717440 hashes the caller's key in place (one 20-byte SipHash `write`
  0x45927a0), `RawTable::find` 0x3ee69c0, out-of-line `Entry::or_default` 0x4717fb0
  (0x70-byte buckets, 80-byte default value).
- Per-token map: `entry` 0x3ccabb0 and `or_default` 0x3f16820 (both out of line), returning a
  balance `{ total +0, hold +8, entry_ntl +0x10 }`.
- Debit: `total.checked_sub(amount)` with `Option::unwrap_failed` (GOT 0x64df830 -> 0x1680c10,
  Location 0x6476690 `l1/src/spot_clearinghouse/types.rs:159:50`), then `hold -= amount` saturating at 0 with the alert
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

- The real map types behind 0x3ccabb0 / 0x3c003c0 (both test an `isize::MIN` niche and `len < 0x20`,
  so a small vector/map hybrid) and the real body of 0x434f660 (stubbed here).

## Reproduce

```
CARGO_TARGET_DIR=/tmp/sbad RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release \
  --target x86_64-unknown-linux-gnu --offline --locked \
  --manifest-path research/work-items/RE-004-node115-spot-balance-apply-delta/harness/Cargo.toml
python3 research/work-items/RE-004-node115-spot-balance-apply-delta/compare.py \
  /tmp/sbad/x86_64-unknown-linux-gnu/release/deps
python3 research/work-items/RE-004-node115-spot-balance-apply-delta/census.py --verify --rebuild
python3 research/work-items/RE-004-node115-spot-balance-apply-delta/got_unwrap.py
(cd research/work-items/RE-004-node115-spot-balance-apply-delta && sha256sum -c MANIFEST.sha256)
```

## Commit title corrections (audit 2026-12-17)

Git history cannot be rewritten, so the wording of two earlier commit titles is corrected here:

- 168105f44d says "match ... byte-for-byte". The evidence (table above, offline.log) is a
  relocation-qualified match: 694/761 bytes raw-equal, every differing byte inside a relocation field.
- 7838cd4eba says "761/761 B". That run was a 761-byte body with 665 bytes raw-equal,
  not relocation-qualified (two cold tail blocks in the opposite order); it registered no
  window. The same commit also carried an unrelated catalogue regeneration of other lanes' windows.

## Operand content (2026-12-22)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. Before this change the harness named invented panic files (sb.rs. The harness also did not build offline: its lockfile wanted registry hashbrown 0.15.5, equivalent 1.0.3 and indexmap 2.10.0, which no checkout vendors. It now patches the vendored indexmap 2.10.0, hashbrown 0.15.4 and equivalent 1.0.2 (src/node115-risk-spot-hold-release/vendor), and the census rebuild reproduces the same body). It now reports the locations node 115 has: l1/src/spot_clearinghouse/types.rs:159:50 (unwrap of the checked total debit), l1/src/qtys/impl_wei.rs:6:1 (overflowing wei subtraction) and l1/src/qtys/mod.rs:835:1 (overflowing wei addition). The registry already attributes this window to risk (its own location is in spot_clearinghouse/types.rs); this packet's windows.json still says assets. They sit in harness files named after the node files, whose other lines are not recovered; lines and columns are set by padding. The bodies are unchanged (census rebuild: Verified 1 complete first-party assets FDE(s) (761 B, raw_equal=694 B / 91.20%)). offline.log holds the build, the audit and the census rebuild.
