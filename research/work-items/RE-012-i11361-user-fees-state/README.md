# RE-012 #11361 · Where the #115 userFees reply takes its values, and hl-node answering it

- Component ID: info-api / hl-node HTTP server (request 20 `userFees`, reader `0x297b000`)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `ab6e57a4e9` (origin/main)
- Claim status: observation (the ten interpreted replies, the anchors, constants and slots
  checked by `verify.py`, the controls); inference (that only startFeeTrial, setReferrer and
  linkStakingUser write the trial, referrer and link records; see Limits)
- Scope included: the reader `0x297b000` run whole with everything it reaches (day collector
  `0x237c590`, row closure `0x2c81080`, chrono add-days `0x16290d0`, the per-user lookups
  `0x4716880`, `0x4716cc0`, `0x4716f00`, `0x2b6e2b0`, the sorted-deque and B-tree searches
  `0x4551c20`, `0x24ccbe0`, `0x35be3b0`, rates `0x3c18260`, schedule conversion `0x2ed6590` and its
  collector `0x2ee5bc0`, referral `0x3c17390`), then the reply selector `0x2f00c30`; `hl-node`
  answering the request from its fee state. Excluded: maps of two or more entries (their hashed
  lookups), spot volume, DEXes other than Main, and the trial, referrer and link records, which
  `hl-node` cannot hold.

The ELF was read as data; nothing was executed.

## Question

`RE-012-i11361-user-fees-reply` fixed the bytes of the reply from a payload, and read but did not
run the reader that fills it. Which state does each value come from, with which arithmetic, and
can `hl-node` answer `userFees` from the state it keeps?

## Evidence

[`verify.py`](verify.py) lays out an exchange in interpreter memory, runs `0x297b000(out, &user,
exchange)` with [`tools/x86_115.py`](../../../tools/x86_115.py) (machine, allocator and libc
hooks of `RE-015-i3921-info-reply-bytes-115`), then runs the selector on the payload it returns and
checks that the arm's drop frees every block the reader allocated and none of the state.
[`states.tsv`](states.tsv) holds ten states (in the form the Rust test reads) and their bodies;
[`observations.txt`](observations.txt) is the output of `verify.py --check`.

Maps hold zero or one entry, which the lookups test before hashing (`0x4716880` and siblings:
length 0 returns null, length 1 compares the key). Day maps are the hybrid the code tests at its
first word: a sorted `VecDeque` {cap, ptr, head, len} of 24-byte rows (date u32, two u64 lanes),
or, with the niche `i64::MIN`, a B-tree whose leaf holds 16-byte values at +0, keys at +0xb8 and
the length at +0xe6 (`0x35be3b5`, `0x35be3d5`). The closure falls back to two `LazyLock`
defaults when a user has no record; they hold what their init functions `0x3d25c00` and
`0x44e9f40` return (interpreted; both are empty maps) and their `Once` words the completed state
0 (the image has 3, and the fast path at `0x2c81228` calls `Once::call` on any non-zero word).

1. **Today** is the `NaiveDate` at exchange +0x60 (`0x297b028`), the date of the last block.
2. **`dailyUserVlm`** (`0x237c590`, range `0..=14` from `0x297b02f`, closure `0x2c81080`):
   fifteen rows, oldest first, `today - 14` through `today` inclusive (the selection window of
   `0x3674670` excludes today; this reply includes it). For a row, the closure walks the user,
   then each sub-account of the list at exchange +0x47c8 (entries 0x40 bytes, address at +0x18):
   - spot: the record at exchange +0x3f0 (+0x20 day map), both lanes doubled when tracker +0xac
     is set (`0x2c812f1`);
   - each DEX of exchange +0x1338 (0x510-byte rows; in mode 2, `+0x170a`, only DEX ids in the
     `0x1ca0100000040001` set or 108..109, as `RE-004-node115-fee-tier-selection-115/mode2-perps`
     found for the selection): the user entry of the DEX (0x98 bytes, key +0x80) and its day map at
     +0x28.

   Lane 0 (maker) sums into `userAdd`, lane 1 (taker) into `userCross`, saturating (report
   `0x64e4ea8`). `exchange` is the exchange spot total at +0x550 (doubled with the flag) plus the
   first lane of each DEX total at DEX +0x2f8. All three are converted from u64 and divided by
   100.0 (`0x450270`, `0x459498`), the date stored at row +0x18.
3. **`feeSchedule`** (`0x2ed6590` on the tracker at exchange +0x1348): `cross`, `add`,
   `spotCross`, `spotAdd` are tracker +0x68..+0x88; `vip` rows are the 0x30-byte tracker rows at
   +0x08 with the u64 cutoff at +0x20 divided by 1e6 (`0x4599a0`) and the four rates; `mm` is a copy
   of +0x20; `stakingDiscountTiers` is one zero pair followed by the rows at +0x38 (`0x2ed6816`);
   `referralDiscount` is tracker +0x88.
4. **The user rates** and `activeStakingDiscount.bpsOfMaxSupply` are the state `0x3c18260`
   returns: zeros for `0xff..ff` and `0xfe..fe`; the 0x78-byte record of an active entry of the
   user map at tracker +0xb0; else the base rates, level 0 and factor 1.0. The trial is the first
   four of its eight rates and its date in milliseconds (`0x297b2da`), none when the date is 0.
5. **`activeStakingDiscount.discount`** is the discount of the last stake row (tracker +0x38) whose
   level is at most `bpsOfMaxSupply`, 0 below the first (`0x297b540..0x297b594`).
6. **`activeReferralDiscount`** (`0x3c17390`) is tracker +0x88 when the user entry's field `r`
   (+0xc4) is 1 and the volume words of its token ledger `T` (+0xa0) sum to less than
   0x9502f8 << 8 (2.5e9 hundredths, 25M USD), else 0.
7. **`feeTrialEscrow`** is word `T` (+0x28) of the token-0 cell of that ledger, divided by the
   power of ten at `0x7cab68` indexed by byte +0x49 of the row at exchange +0xb0 (the token's
   decimals, as `RE-012-i11361-user-fees-reply` reads it); **`nextTrialAvailableTimestamp`** is field `l` (+0xc0) plus 90 days in
   milliseconds, none when 0; **`stakingLink`** is the map at exchange +0x4c10, null when absent.

Results of the ten cases: the B-tree day maps give the same body as the deque (case 8 vs 2); a
wrapped deque (cap 6, head 4) and days before 1970 read correctly; a stake row equal to the level
applies (case 3, level 0 and a row at 0); a level above every row takes the last; both special
addresses read zero rates and level; mode 2 keeps DEX 0. Six one-byte mutations change 1 to 10
of the 10 replies (day range end, the stake row test, the leading zero pair, the referral slot,
the taker lane offset, the row date sign).

## Implementation and comparison

- `src/hl-node/src/fee_tiers.rs`: `FeeTiers::user_fees` builds the payload from the state hl-node
  keeps: its days (user and sub-accounts; Main only, no spot) and day totals, the schedule rows,
  `selection::current_state` for the rates and level, `selection::stake_discount` for the
  discount. `FeeTiers` gains `referral_discount` (tracker +0x88), stored after the spot rates.
  The trial, escrow, next trial, referrer and link are those of a user without such records.
- `src/hl-node/src/engine.rs`, `http_server.rs`: `/info` answers `userFees` for the day of the
  latest block when the engine holds a fee schedule; otherwise it keeps the 500 of a request
  whose state is not loaded.
- Tests: `fee_tiers::tests::the_user_fees_reply_is_that_of_the_interpreted_reader` rebuilds each
  of the ten states from `states.tsv` and gets the #115 body byte for byte (10/10); dividing the
  cutoff by 1e5 or dropping the leading zero pair fails it. `tests/trades.rs`
  `fees_follow_the_volume_of_earlier_days_and_the_stake` now also asks `userFees` over HTTP after
  a restart: the seller's full body (two days of maker volume, the selected second VIP row) and
  the staker's discount.

## Reproduce

Linux x86-64, Python 3.12.3, rustc 1.95, from the repository root:

```sh
p=research/work-items/RE-012-i11361-user-fees-state
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --check | diff -u "$p/observations.txt" -
CARGO_TARGET_DIR=work/target cargo test --offline --manifest-path src/hl-node/Cargo.toml --lib fee_tiers
CARGO_TARGET_DIR=work/target cargo test --offline --manifest-path src/hl-node/Cargo.toml --test trades fees_follow
```

## Limits and next step

- hl-node refuses startFeeTrial, setReferrer and linkStakingUser (`block_actions.rs`: an action
  it does not implement refuses the block). That these are the only writers of the trial, `r`,
  `l` and the link map is inferred from the action names and the fees packets, not from a
  writer census. The escrow word grows by the trial part of a fill fee
  (`action-dispatch` `fees.rs`, `0x3c15e9a`), which is 0 without a trial record.
- Maps with two or more entries, spot volume and DEXes other than Main were not run; hl-node has
  neither spot trades nor other DEXes.
- A passing body shows the arithmetic and layout for these states; it does not show that hl-node's
  fee state equals that of a synchronized #115 node.
- No progress gate is requested. Next: the remaining request types grouped by the state they
  read (issue list, `[hard]` item).
