# RE-008 #3919: the dust collection 0x3bfc7e0 that begin_block's dust conversion calls

- Component ID: exchange (issue #3919, `begin_block` item; the dust
  conversion of RE-008-node115-begin-block-spot-dust-order, followed by the
  sweep of RE-008-node115-begin-block-spot-dust-sweep).
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main f7af0efa5b (2026-12-23). No reference source.
- Claim status: every row is an observation from running the target's
  instructions from the entry of 0x3bfc7e0. Field names (total, hold,
  entry_ntl) come from the sweep and RE-007-i3920-register-asset-transfer
  packets. The map at spot `+0x590` is not in the Debug field list
  (0x3bfd020) and stays unnamed here ("records").
- Scope included: the complete FDE `0x3bfc7e0..0x3bfcf57` (reached through
  slot 0x64e78d8, `R_X86_64_RELATIVE` 0x3bfc7e0; begin_block calls it at
  0x54ad620) and, as target code, the user hash 0x4717440, probe 0x3ee69c0,
  or_default 0x4717fb0, token entry 0x3ccabb0 / 0x3f16820, ring search
  0x45584b0 and removal 0x456e750, the B-tree to vector conversion 0x3dbe740 /
  0x3905a40, the credit 0x3bfa910 with the record insert 0x3c003c0 and the
  notional 0x434f660. 13 FDE extents are checked.
- Scope excluded: the B-tree form of the users argument (iterator
  0x37c4430, `0x3bfc9c0`); the B-tree branch after the second lookup
  (`0x3bfcbfc..0x3bfcc2d`, removal 0x3902db0) and the conversion at
  `0x3bfcd5b`, not reached because 0x3ccabb0 has already put each row (up to
  five entries here) in vector form; a record map that starts in B-tree form
  or holds two-level sets; the panic at `0x3bfcedc` (a total below itself,
  unreachable); the alert body and the panic entry (stubbed, recorded). No
  byte window, identity or gate change is claimed.

## Reproduce

Python 3.12 standard library; the binary is read as data and never executed.

```sh
P=research/work-items/RE-008-node115-begin-block-spot-dust-gather
python3 -B $P/verify.py --check --self-test        # about 1 s; writes nothing
cargo +1.95.0 test --offline --manifest-path src/exchange/Cargo.toml --test begin_block_spot_dust_gather_115
sha256sum -c $P/MANIFEST.sha256                    # from the repository root
```

`verify.py --save` regenerates
`src/exchange/tests/data/begin_block_spot_dust_gather_115.tsv`; `verify.log`
is the output of `--check --self-test`.

## Method

`verify.py` extends the sweep packet's harness (itself the fixture of
RE-007-i3920-register-asset-transfer): the exchange block with the spot
ledger at `+0x80`, the user IndexMap at `+0x3f0`, balance maps as VecDeques
(also wrapped) or one- and two-level B-trees. Added: the users argument, a
VecDeque of 32-byte rows (user at `+0`, the group's amount at `+0x18`), and
the record map at spot `+0x590` (exchange `+0x610`), a VecDeque of 48-byte
rows (user at `+0`, a `BTreeSet<usize>` `{root, height, len}` at `+0x18`;
leaves of 0x68 bytes, keys at `+8`, length u16 at `+0x62`), read back after
each run. The call is `0x3bfc7e0(exchange + 0x80, token, &users, px)`. After
every run the user table is re-validated; exchange bytes outside the user
map and the record map, the token rows and the argument must be unchanged,
and every new allocation must be owned (no leaks).

## Observations

1. For each user of the argument, in order: the user row is found or
   inserted (`or_default` 0x4717fb0: `user-without-row` leaves an empty row),
   the token entry is found or inserted (0x3ccabb0), its total is added to a
   sum, the hold gets `hold + total` (a carry alerts once with 0x6487460 and
   saturates), total and hold lose the total, and the entry is removed from
   the row (ring removal 0x456e750). The amounts stored in the argument are
   never read (`amounts-ignored`). A held balance moves with its total and
   the hold disappears with the entry (`two`: D's hold 7). A zero total and
   a missing token also end with no entry (`zero-total`,
   `user-without-token`, `tree2-row-missing`).
2. The sum saturates at `u64::MAX` with one alert (`sum-saturates`).
3. 0x3bfa910 then credits the sum to `0xee` x 20 (flag 0, `r9` = px): it
   records `(system, token)` through 0x3c003c0 in the map at spot `+0x590`
   (inserting the user row or adding the token to its set; a set that has the
   token stays; `records-*`), creates the system row and entry if missing,
   adds the sum to total (saturating with one alert,
   `system-total-saturates`), and leaves hold as it was (`system-held`). This
   happens for an empty group too (`empty-group*`: a zero entry and a record).
4. Entry notional on the credit: token 0 or px 0 keep it; otherwise 0x434f660
   values `old total + sum` (when entry_ntl is 0) or `sum` (when not) at px
   and adds it unless the add carries (`two-px`: 530 x 2,000,000 / 10^6 =
   1060; `system-has-token`: 50 + 530 x 2 = 1110; `ntl-add-wraps` kept).
   0x434f660 panics with Location 0x6476a48 (`l1/spot_meta.rs:1206:57`) for
   `wei < sz` after the total was credited (`bad-scale-px`).
5. The system address inside the group is drained and credited back with the
   others (`system-in-group`: 100 + 50, its old entry_ntl 9 is replaced by
   the price of 150).
6. Rows in B-tree form come back in vector form (`btree-row`, `tree2-row*`),
   as in the sweep and RE-007-i3920 packets. token_fees_collected is not
   touched; no event.

## Results

32 runs: 31 ok, 1 panic, 3 with alerts. Vectors sha256
`321cb6918f001a36c65f6cfd493d328115fe4333d169ff48e6edec078b377be2`.

Rust: `src/exchange/src/spot_dust_gather.rs` (`gather_dust_to_system` over
`SpotClearinghouse` with the `+0x590` records as a
`BTreeMap<Address, BTreeSet<usize>>`; `DustGather { amount,
saturation_reports, priced }`; the credit through
`SpotBalance::apply_delta`). The test
`src/exchange/tests/begin_block_spot_dust_gather_115.rs` rebuilds every row's
callees, status, alert count, users and records from the inputs.

Target mutations in `verify.py --self-test` (each changes its row):

| Mutation | Row |
|---|---|
| sum add `add rbp,r15` -> `add r15,r15` at 0x3bfcada | `two` |
| sum carry `jb` -> `jae` at 0x3bfcadd | `sum-saturates` |
| token found in the ring `jne` -> `je` at 0x3bfcc52 | `ring-row` |
| credit flag `xor ecx,ecx` -> `mov cl,1` at 0x3bfcf0f | `two` |
| record call 0x3c003c0 -> 5-byte nop at 0x3bfaa4a | `two` |

Model mutations (applied by hand, each fails the test): no user row insert
(`user-without-row`), zeroing instead of removing the entry (`two`), no
record (`two`), no hold-carry report (`hold-saturates`), never pricing
(`two-px-small`).

## Next question

begin_block's zero-lot path `0x54ad639..0x54ad756` after these two calls
(the drop of the group map at stack `+0x360`, through 0x51dcbd0 for the
B-tree form), and the order path `0x54ad7b8..0x54ae021`; what the map at
spot `+0x590` is read for elsewhere.
