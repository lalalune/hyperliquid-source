# RE-008 #3919: the system-address token sweep 0x3bfc100 that begin_block's dust conversion calls

- Component ID: exchange (issue #3919, `begin_block` item; the dust
  conversion of RE-008-node115-begin-block-spot-dust-order and the spot
  system order of RE-008-node115-begin-block-spot-dust-place).
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main after PR #12812. No reference source.
- Claim status: every row is an observation from running the target's
  instructions from the entry of 0x3bfc100. The field names (total, hold,
  entry_ntl, token_fees_collected) come from the packets cited below.
- Scope included: the complete FDE `0x3bfc100..0x3bfc378` (reached only
  through slot 0x64e78e0, `R_X86_64_RELATIVE` 0x3bfc100) and everything it
  reaches, as target code: the SipHash-1-3 user hash 0x4717440, the table
  probe 0x3ee69c0, the user entry or_default 0x4717fb0 (with the IndexMap
  insert and table growth it reaches), the ring search 0x45584b0 and the
  B-tree walk, the hold reservation 0x3bf4b00 (GOT 0x64e5af8), the balance
  update 0x3bfa910 with its token entry 0x3ccabb0 / 0x3f16820 and the
  notional 0x434f660, the token_fees_collected entry 0x3cd0da0 and its
  or_insert 0x3f14f20. 12 FDE extents are checked.
- Scope excluded: the callers' code around the slot calls (begin_block
  `0x54ad633`, `0x54ad81a`, `0x54ada76`, `0x54addc9`, the system order
  `0x54c938a` and copies, and `0x54f043a` / `0x54f1a0a` / `0x2c0201e`); the
  price argument's source 0x3bf61d0 (slot 0x64e78d0); 0x3bfc7e0 (slot
  0x64e78d8); the alert 0x4524e40 body (stubbed, argument recorded); the
  panic entry (stubbed, Location recorded); jemalloc and libc mem* stand-ins.
  No byte window, identity or gate change is claimed.

## Reproduce

Python 3.12 standard library; the binary is read as data and never executed.

```sh
P=research/work-items/RE-008-node115-begin-block-spot-dust-sweep
python3 -B $P/verify.py --check --self-test        # under 1 s; writes nothing
cargo +1.95.0 test --offline --manifest-path src/exchange/Cargo.toml --test begin_block_spot_dust_sweep_115
sha256sum -c $P/MANIFEST.sha256                    # from the repository root
```

`verify.py --save` regenerates
`src/exchange/tests/data/begin_block_spot_dust_sweep_115.tsv`; `verify.log`
is the output of `--check --self-test`.

## Method

`verify.py` loads the harness of RE-007-i3920-register-asset-transfer
(relocated image, allocator and libc stand-ins, the exchange block with the
spot ledger at `+0x80`: token rows at `+0xa8` of 0x158 bytes, the user
IndexMap at `+0x3f0` with a hashbrown table built from SipHash-1-3, balance
maps as VecDeques (also wrapped) or one- and two-level B-trees,
token_fees_collected at `+0x5b0`), adds the system address `0xee` x 20 as user
`E`, and calls `0x3bfc100(exchange + 0x80, token, px)`. After every run it
re-reads the whole user table (slots, h2 bytes, growth_left, stored hashes),
requires the exchange bytes outside the two maps and the token rows
unchanged, and every new allocation owned by the maps. Tokens: the eight rows
in the vector file's header (USDX 2/8, PURR 0/5, HYPE 2/8, ZERO 0/0, BIG 0/18,
an empty name 0/6, BAD 8/2 with `wei < sz`, HUGE 0/30).

## Observations

Arguments (call sites): `rdi` = spot (exchange `+0x80`), `rsi` = token,
`rdx` = a price passed on to 0x3bfa910 as `r9` (`0x3bfc30b`). begin_block
passes token 0 and 0 at `0x54addc9` and through the system order at
`0x54c938a`; at `0x54ad633` it passes the dust token and the result of slot
0x64e78d0 (0x3bf61d0), at `0x54ad81a` and `0x54ada76` the token and `r15`.

1. The system address (16 bytes at 0x450f10 plus `0xeeeeeeee`) is looked up
   with `or_default` 0x4717fb0: with no system row, an empty row is
   inserted (also growing a full 4-bucket table) even though nothing is
   swept (`no-system-row`, `no-users`, `grow`, `grow-token2`).
2. A token missing from the row, an empty row, or a zero total returns
   before any other call (`token-missing`, `empty-row`, `zero-total`,
   `zero-total-held`, `btree-missing`).
3. 0x3bf4b00 is called with the whole total. It refuses (nothing changes)
   a token at or past the token list and any nonzero hold, since
   `hold + total <= total` only holds for hold 0 (`held-1`, `held-all`,
   `held-over`, `token-past-list`, `tree2-held`, `fees-untouched-held`).
4. Otherwise 0x3bfa910 debits the total with the debit flag 1: total and
   hold become 0. `entry_ntl`: kept for token 0 or px 0; with px nonzero and
   another token, a nonzero value below `0x28f5c28f5c28f5c` becomes 0, one at
   or above it is kept (`hype-ntl-bound`, `hype-ntl-max`), and a zero one is
   priced through 0x434f660 at the zero total, giving 0 (`hype-ntl0-px`,
   `hype-px-max`, `purr-px`).
5. 0x434f660 panics with Location 0x6476a48 (`l1/spot_meta.rs:1206:57`, see
   RE-001-node115-loc-edge-3bf52b2) on a token with `wei < sz` or with
   `10^(wei - sz)` overflowing, after the balance was already zeroed and
   before the fee add (`bad-scale-px`, `huge-scale-px`). With px 0 or a
   nonzero entry_ntl the same tokens sweep normally.
6. `token_fees_collected[token]` (spot `+0x530`) gains the total; a carry
   saturates at `u64::MAX` and calls 0x4524e40 with 0x6487460 once
   (`fees-saturate`, `fees-at-max`; an exact `u64::MAX` does not alert).
   A missing entry is inserted; deque, wrapped ring and B-tree fee maps.
7. Only the system row and the fee map change: other users' balances of the
   same token (`usdc-among`, `nine-users` among 9 rows in 16 buckets) and
   the system row's other tokens are untouched. No event is emitted.
8. Form: B-tree balance and fee maps read back in VecDeque form with the
   same entries once the entry functions ran, as RE-007-i3920-register-
   asset-transfer also observed. The vectors record the form; the model and
   test compare contents.

## Results

49 runs: 31 swept, 7 refused by the hold, 9 with nothing to sweep, 2 panics.
Vectors sha256 `72d8088f6033d46d743044405dae0719faea473524e0dc96cf5a5383202e1295`.

Rust: `src/exchange/src/spot_system_sweep.rs` (`sweep_system_token` over
clearinghouse's `SpotClearinghouse`, using `SpotBalance::apply_delta` for
0x3bfa910 and `SpotTokenSpec::wei_per_lot` for the 0x434f660 scale;
`SystemSweep` reports Nothing / Refused / Swept with `priced` and
`fees_saturated`). The test `src/exchange/tests/begin_block_spot_dust_sweep_115.rs`
rebuilds every row's callee sequence, alert, status, users and fee map from
the inputs through the model.

Target mutations in `verify.py --self-test` (one byte each; every one changes
its row):

| Mutation | Row |
|---|---|
| total-0 return `jne` -> `je` at 0x3bfc2ac | `usdc` |
| hold result `je` -> `jne` at 0x3bfc2f6 | `held-1` |
| debit flag 1 -> 0 at 0x3bfc303 | `usdc` (halts: the credit path writes exchange bytes past the fee map) |
| fee add `add r12` -> `add rcx` at 0x3bfc339 | `fees-existing` |
| saturation `jb` -> `jae` at 0x3bfc33c | `fees-saturate` |
| entry_ntl bound `jae` -> `jb` at 0x3bfaac0 | `hype-ntl-bound` |
| token-0 skip `je` -> `jne` at 0x3bfaa85 | `usdc-ntl-kept` |

Model mutations (applied by hand, each fails the test): no `or_default`
insert (`no-system-row`), hold check ignored (`held-1`), entry_ntl tracked
for px 0 (`hype-px0`), no token-list bound (`token-past-list`), wrapping fee
add (`fees-saturate`).

## Next question

begin_block `0x54ad7b8..0x54ae021` after the system order: the placed size
check against `out[2]`, the average price in f64, 0x3bfc7e0, 0x4ef4a80,
0x582c1a0, 0x3bfaec0 and the "Spot Dust Conversion" ledger event through
0x51fbf70, run with 0x54c9200's outputs stubbed and 0x3bfc100 as modelled here.
