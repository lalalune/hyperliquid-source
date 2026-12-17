# RE-004: How does node #115 pick a user's fee rates from 14-day volume, and how do they become a fill debit or rebate?

- Component ID: `fees` (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `4da700dd6a40da3f22a689e80e232894c0550eb8` at packet start.
- Claim status: **observation** for every instruction, data, relocation, extent, cross-reference
  and instantiation fact checked by `verify.py`; **inference** for the names VIP, MM, stake
  discount, cross = taker and add = maker; **unresolved** items are listed under Results.
- Scope included: the daily selection driver `0x54c7b10`, the 14-day window `0x3674670`, the
  per-user selection `0x54c2af0` (and its instantiation `0x54c4510`) on the path without an
  active trial, including its `+0x3ca0` index gate and the lookup `0x3ed25b0`, the
  current-state reader `0x3c18260`, the standard perp path of the quote
  `0x3c15ba0` (no DEX multiplier, no reduced factor, no trial, no builder), and the debit/rebate
  read by the fill caller at `0x4485d51..0x4485dd4`.
- Scope excluded: the active-trial branch and its settlement, the staked-amount derivation, the
  internals of the exchange-wide window helpers, the referral discount and reward functions
  (RE-010 packets), multiplier/builder/distribution paths, and the account write after the
  charge (RE-010-node115-netting-settlement).

Coordinates are ELF virtual addresses. FDE ranges are unwind extents, not source boundaries.

## Reproduce

From the repository root, with Python 3 and Capstone 5.0.7 (enforced by the script):

```sh
python3 research/work-items/RE-004-node115-fee-tier-selection-115/verify.py
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test tier_selection
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test integration \
  fee_tiers_staking_referral_spot_and_builder_fees
(cd research/work-items/RE-004-node115-fee-tier-selection-115 && sha256sum -c MANIFEST.sha256)
```

`verify.py` reads the pinned ELF only. It authenticates the digest, parses sections, RELA and
FDEs with `tools/elf_index.py` and `tools/fde_extents.py`, decodes 55 windows from their FDE
starts (1,379 instructions, 6,598 bytes), checks 231 facts, rescans all of `.text` for direct
`E8`/`E9` references to seven functions, compares `0x54c4510` with `0x54c2af0` operand by
operand, recomputes the boundary values used by the Rust tests from constants read out of the
binary, and requires 33 corruption controls to be rejected. It then runs `reader.py`, which
interprets all 71 instructions of `0x3c18260` with the shared offline interpreter
`tools/x86_115.py` on nine cases and requires ten code mutations to change an output, and
`selection_emu.py`, which interprets `0x54c2af0` and `0x54c4510` (with the reader and the index
lookup `0x3ed25b0` as real code) on twenty cases and requires twenty-four code mutations to
change an output (each of the twelve blend mutations exactly the cases aimed at it). Runtime is
about six seconds. The binary is never executed. Rust checks used toolchain 1.95.0 from
`rust-toolchain.toml`.

## Evidence

### Observations

**Daily driver `0x54c7b10..0x54c870b`.** Five direct callers: `0x538edd1` and `0x5392b3b`
(FDE `0x538cd30..0x5397b4d`), `0x54ba941`, `0x5529620`, `0x55f9fde`. Unless byte
`exchange+0xb9a` is 2, it skips the update (jump to `0x54c85e8`) when dword `[rsi]` is not
below dword `exchange+0x60` (`0x54c7cc2..0x54c7cc8`), and uses `exchange+0x60` as today. Mode 2
instead compares values derived with `/3600` and `/60` arithmetic from `[rsi+4]` and
`exchange+0x64`. The exchange
lane is `0x5b012a0(exchange+0x80, today, 14)`, doubled with saturation when byte
`exchange+0x884` is set, plus `0x5b015a0(dex, today, 14)` for each perp DEX (array
`exchange+0x7c8`, count `+0x7d0`, stride `0x510`). Carries report through slot `0x64e4ea8`
with Location `l1/src/qtys/impl_ntl.rs:682:1`. The total is stored at `[rsp+0x98]`. The
driver puts pointers to the exchange, today, that lane and the supply option in a closure
(`0x54c7e0c..0x54c7e39`) and calls `0x5b33d50` at `0x54c7e6c`. That function calls `0x5b359e0`
at `0x5b33e02`. Then `0x5b359e0` loads `rsi`, `ecx`, `r8`, `r9` and a stack word from four
closure pointers (`0x5b35b16..0x5b35b32`) and calls the selection at `0x5b35b43`. The parallel
splitting between these frames was not traced. Each returned 0x98-byte record except tag 3
(`0x54c8046`) is applied to the index map at `exchange+0x888`, which is fee tracker `+0xb0`.
Entries are 0x100 bytes with the 20-byte user at `+0xe8`. An absent user gets a new entry
(`0x54c83dc`). Both paths write qword 1 to entry `+0` and copy record `+0x08..+0x80` to entry
`+0x08..+0x80` (`0x54c8213..0x54c827f`). Tag 2 continues with the next record.

**Window `0x3674670..0x3674a39`** (six direct callers, listed in `records.json`). Zero days
returns `(0, 0)`. For `k = 1..=days` it subtracts `k` days from today through slot
`0x64e0aa0 -> 0x16290d0`. A failure panics with "`NaiveDate - TimeDelta` overflowed" at
`chrono/src/naive/date/mod.rs:2061:38`. Today itself is never read. A first word of
`i64::MIN` selects a B-tree with i32 date keys at node `+0xbc` and 16-byte values; otherwise a
deque of 24-byte rows (date, lane 0, lane 1) is searched with `0x4551c20`. For each day found,
lane 0 is added first, then lane 1, each saturating to `u64::MAX` with one report per carry.

**Selection `0x54c2af0..0x54c4508`** (6,680 bytes; only caller `0x5b35b43`). It starts with an
empty record vector `{0, 8, 0}` at `[rsp+0x70]` (`0x54c2b1d..0x54c2b3b`) and an index gate
(`0x54c2b5b..0x54c2be6`). The index at `exchange+0x3ca0` has its entry pointer at `+0x3ca8`,
its length at `+0x3cb0`, control bytes at `+0x3cb8`, the bucket mask at `+0x3cc0` and SipHash
keys at `+0x3cd8`/`+0x3ce0`. With length 1 the user is compared with the 20 bytes at entry
`+8` (`movdqu`/`movd`, `pmovmskb == 0xffff`). With a larger length the user is hashed by
`0x4717440` and looked up by `0x3ed25b0`. That lookup matches the top seven hash bits in the
control groups, reads the entry index from the slot below the control bytes, checks it against
the length, compares the key at entry `+8` of 48-byte entries and returns `rax = 1` (index in
`rdx`) on a hit or `rax = 0`. A one-key match or a hit jumps to `0x54c3396`, which copies the
still-empty vector to the output and returns. No state read, window, sub-account list or tier
table is touched. A zero length goes straight to the selection. `0x2beafb0` begins with the same
gate (`0x2beb01b..0x2beb0a6`, skip target `0x2beb856`). The tracker is `exchange+0x7d8`
(`0x54c2bf0`). The current state comes from slot `0x64e6a50 -> 0x3c18260`.
Today for every window is read again from dword `exchange+0x60` (`0x54c2c3c`).
- Volume: the user, then each sub-account row (64-byte rows from `0x4716880` on
  `exchange+0x3c58`, address at `+0x18`; iterator `0x54c2cc0..0x54c2d3d`). Per account, the
  spot row `+0x20` gives a 14-day window. Each lane is doubled when tracker `+0xac` is set; a
  lane with bit 63 set becomes `u64::MAX` and reports. Each included perp DEX row `+0x28`
  window is then added. Account lanes are added to the totals.
- VIP (`0x54c31c1..0x54c33d6`): base rates are tracker `+0x68..+0x88`, and rows are the 48-byte
  entries at tracker `+0x08`/`+0x10`. The total is `lane1 + lane0`, saturating. The scan starts
  at the last row and takes the first row whose `cutoff / 10000` does not exceed the total. The
  divisor is `mul 0x346dc5d63886594b; shr rdx, 0xb`, and `verify.py` proves it is exact for
  all u64 cutoffs (error 432 <= 2^11). Each lane, dispatched through table `0x926a1c`, becomes
  the tier rate when the base is NaN or the tier rate is smaller (`minsd`, `cmpunordsd`). The
  factor is row `+0x28`, or 1.0 when no row is selected. On a carry, the scan reports before
  each row it tests. `u64::MAX` selects the last row, so there is exactly one report.
- MM (`0x54c33d6..0x54c3534`): rows are 16-byte (cutoff, add) entries at tracker
  `+0x20`/`+0x28`. The threshold is the cutoff times the exchange lane as f64. A nonfinite
  product gives zero; otherwise the product is clamped to `[0, 2^64]` and converted with
  truncation, and values above `2^64 - 2048` become `u64::MAX`. The scan starts at the last row
  and takes the first row whose threshold lane 0 reaches. Lanes 1 and 3 then take the same
  NaN-aware minimum with `add`.
- Level: `(f64 staked / f64 supply) * 10000.0` (`0x54c3ab9..0x54c3b07`). Every other path to
  `0x54c3c5c` keeps 0.0, including an absent supply option (`0x54c3769..0x54c377c`), zero
  supply, and a borrow at `0x54c3a9d`.
- Stake discount (`0x54c3c5c..0x54c3d3f`): rows are 16 bytes at tracker `+0x38`/`+0x40`. The
  discount comes from the row before the first threshold strictly above the level; an
  unordered compare never stops the scan. It is zero when the first row exceeds the level. Each
  rate `r` becomes `r * (1 - d)` only when `0 < r`.
- With no old trial (`0x54c3d45..0x54c3d62`), the record has tag 2 and dword 0. Each
  sub-account and then the user is compared with its own current state. The comparison uses
  ordered f64 equality on the factor, the four rates and the level, plus the trial part. A
  record is pushed only when they differ. The record holds tag `+0`, rates `+0x08..+0x28`,
  level `+0x28`, trial values `+0x30..+0x70`, trial date `+0x70`, factor `+0x78` and the
  address at `+0x80`.
- `0x54c4510..0x54c5f28` (only caller `0x5b3cf53`) has the same 1,339 instructions. The only
  differences are 163 branch targets moved by `0x1a20`, 42 field displacements of `+0xb70`, 6
  references to table `0x926a30` instead of `0x926a1c`, and the callee `0x5b9c890` in place of
  `0x5b7a610`. The 42 displacements are every argument field from `+0x7c8` upward (index,
  tracker, DEX array, mode byte, sub-account list, staking fields). Today (`+0x60`) and the
  volume map (`add rax, 0x3f0`) keep their offsets.

**Interpreted selection (`selection_emu.py`).** The interpreter runs `0x54c2af0` and
`0x54c4510` from entry to return. `0x3c18260` and `0x3ed25b0` run as real code. The other
callees are hooks that check their arguments: hash `0x4717440` (fixed value), fee map lookup
`0x4716f00`, sub-account list `0x4716880`, volume row `0x4716cc0`, window `0x3674670` (the
case's lanes), report slot `0x64e4ea8` and vector growth slot `0x64e7988`. The twin gets the
same memory with its argument 0xb70 lower. The shared decoder lacks `cmpunordsd`, the packed
`cmp` predicates 0, 1, 3 and 4, `shufps`, `movmskps` and `minpd`, so these are decoded locally at
the 24 recorded sites. Both functions give the same results on all twenty cases. With one VIP
row (cutoff 5,000,000,009,999, factor 0.25) and lanes `(3e8, 2e8)`, the index cases are:

| `+0x3ca0` index | records | hooks reached |
| --- | --- | --- |
| empty | one: VIP rates, level 0, factor 0.25, tag 2, word 0, date 0 | state, sub-accounts, volume, window |
| one key = user | none (`{0, 8, 0}`) | none |
| one near key | one, as above | state, sub-accounts, volume, window |
| three keys with the user | none | hash only |
| three keys without it | one, as above | hash, then as above |
| empty, lanes `(299,999,999, 2e8)` | none: the base state equals the default | state, sub-accounts, volume, window |

The fourteen scan cases use an empty index, base rates `(0.00045, 0.00015, 0.0007, 0.0004)`
(two of them put NaN in base lanes, as listed) and, for the stake rows, hooks that supply the staked amount and an empty vector, so that
`0x54c3a9d..0x54c3b07` computes the level from `staked / 10,000`:

| tables and inputs | record |
| --- | --- |
| VIP rows `(4e-4, 1.2e-4, 6e-4, 3e-4; 0; 0.9)`, `(3e-4, 6e-5, 5e-4, 2e-4; 5e12; 0.5)`, lanes `(3e8, 2e8)` | second row: rates `(3e-4, 6e-5, 5e-4, 2e-4)`, factor 0.5 |
| same rows, lanes `(3e8, 199,999,999)` | first row, factor 0.9 |
| MM rows `(0.001, -1e-6)`, `(0.005, -1e-5)`, exchange lane `1e9`, lane 0 `6e6` | add `-1e-5` on lanes 1 and 3 |
| same, lane 0 `2e6` | add `-1e-6` |
| same, lane 0 `999,999` | none: the default state |
| stake rows `(10, 0.05)`, `(100, 0.1)`, `(1000, 0.2)`, staked 100 | level 100.0, discount 0.1 (taker rate 0.000405) |
| stake rows `(10, 0.05)`, `(NaN, 0.07)`, `(100, 0.1)`, `(1000, 0.2)`, staked 100 | level 100.0, discount 0.1 |
| same NaN rows, staked 10 | level 10.0, discount 0.07 (taker rate 0.0004185) |
| VIP row `(4e-4, 2e-4, 6e-4, 5e-4; 0; 0.9)`, lanes `(3e8, 2e8)` | rates `(4e-4, 1.5e-4, 6e-4, 4e-4)`: lanes 1 and 3 keep the base, factor 0.9 |
| VIP row `(4e-4, -2e-4, 6e-4, -2e-4; 0; 0.9)`, MM row `(0.005, -1e-4)`, exchange lane `1e9`, lane 0 `6e6` | rates `(4e-4, -2e-4, 6e-4, -2e-4)`: the MM add keeps the lower VIP add, factor 0.9 |
| VIP row `(5e-4, 1e-4, 8e-4, 3e-4; 0; 0.9)`, lanes `(3e8, 2e8)` | rates `(4.5e-4, 1e-4, 7e-4, 3e-4)`: lanes 0 and 2 keep the base, factor 0.9 |
| VIP row `(NaN, 1e-4, NaN, 3e-4; 0; 0.9)`, lanes `(3e8, 2e8)` | rates `(4.5e-4, 1e-4, 7e-4, 3e-4)`: a NaN tier rate keeps the base, factor 0.9 |
| base `(NaN, NaN, NaN, NaN)`, VIP row `(4e-4, 1.2e-4, 6e-4, 3e-4; 0; 0.9)`, lanes `(3e8, 2e8)` | rates `(4e-4, 1.2e-4, 6e-4, 3e-4)`: every NaN lane takes the VIP rate, factor 0.9 |
| base `(4.5e-4, NaN, 7e-4, NaN)`, MM row `(0.005, -1e-4)`, exchange lane `1e9`, lane 0 `6e6` | rates `(4.5e-4, -1e-4, 7e-4, -1e-4)`: NaN lanes 1 and 3 take the add, factor 1.0 |

So the VIP and MM scans take the last qualifying row: a forward first match would give factor
0.9 and add `-1e-6`. A threshold equal to the level keeps its row, and a NaN threshold never
stops the scan. An inclusive stop would give 0.05 at level 100 and 0.0 at level 10. The two
rows after the stake rows answer review findings 2 and 3 on `88a9e0b58`: every earlier VIP or
MM row was below the lane it blends into, so the minimum equalled replacement. Replacing the
lane-1 blends with the row value would give `2e-4` (VIP) and `-1e-4` (MM). Those two rows pin
only the non-NaN minimum on lanes 1 and 3 (review finding 1 on `28cbbb0a4`). The last four rows
add VIP lanes 0 and 2 above the base, NaN VIP rates, and NaN base lanes for the VIP and MM
blends. Without them, replacement on VIP lanes 0 and 2, or a blend without its NaN test,
changed no output.

Every gate instruction is reached. Twenty-four one-byte mutations are each detected: the four
gate branches, the one-key key offset, the length offset, the lookup's hit value and its key
offset, the VIP and MM scan branches (`0x54c327f`, `0x54c3498`), the stake first-row and scan
branches (`0x54c3cb0` `ja` made `jae`, `0x54c3cd8` `jbe` made `jb`), and twelve blend
mutations. `BLEND_CONTROLS` requires each blend mutation to change exactly these cases:

| blend mutation | cases changed |
| --- | --- |
| VIP lane 0 or 2 replacement: `minsd xmm1, xmm0` made `minsd xmm1, xmm1` (modrm `0x54c4382` or `0x54c4456`, `0xc8` to `0xc9`) | VIP lanes 0 and 2 above the base; NaN VIP rates on lanes 0 and 2 |
| VIP lane 1 or 3 replacement (modrm `0x54c43ec` or `0x54c44c0`, `0xc8` to `0xc9`) | VIP lanes 1 and 3 above the base |
| MM lane 1 or 3 replacement: `minsd xmm2, xmm0` at `0x54c34e3` made `minsd xmm2, xmm2` (`0x54c34e6`, `0xd0` to `0xd2`); `minsd xmm1, xmm0` at `0x54c351f` made `minsd xmm1, xmm1` (`0x54c3522`) | the MM add above the VIP add |
| VIP NaN test made `cmpltsd` on lane 0, 1, 2 or 3 (predicate byte `0x54c4376`, `0x54c43e0`, `0x54c444a` or `0x54c44b4`, 3 to 1) | NaN base lanes take the VIP rates |
| MM NaN test made `cmpltsd` on lane 1 or 3 (`0x54c34eb` or `0x54c3516`, 3 to 1) | NaN base lanes 1 and 3 take the MM add |

A lane compared with itself by `cmpltsd` is always false, so those mutations leave a NaN lane
NaN and change nothing else. The blends read the row value (`(%r15)`, `-0x28/-0x20/-0x18(%rax)`
with `rax = row + 0x30`; MM add at row `+8`) and the current lane (`[rsp+0x138]`, `+0x90`,
`+0x130`, `+0x88` for lanes 0 to 3) and store `cmpunord(current) ? row : minsd(row, current)`.
`minsd` returns its source, the current lane, when either value is NaN, so a NaN tier rate
keeps the current lane.
In a pushed record the trial words `+0x30..+0x70` hold stale frame values when the date at
`+0x70` is zero. Readers copy them only for a nonzero date.

**Current state `0x3c18260..0x3c18389`** (called through slot `0x64e6a50` from `0x54c2c2b` and
`0x54c3f94`). Users `[0xff; 20]` and `[0xfe; 20]` (16-byte operands `0x453b70`, `0x4543c0`,
`0x455bb0`) get zero rates, level, trial date and factor without a lookup. Otherwise
`0x4716f00(tracker+0xb0, user)` returns the entry. An absent or inactive entry
(`cmp byte [rax], 0`) gives the tracker `+0x68..+0x88` rates, level 0, trial date 0 and factor
bits `0x3ff0000000000000`. An active entry is copied: rates `+0x08..+0x28`, level `+0x28`, trial
date `+0x70`, the trial values `+0x30..+0x70` only when that date is nonzero, and factor
`+0x78` (`0x3c182d3..0x3c1837e`). `reader.py` interprets these bytes on nine cases. They cover
both special users with a stored record, a near-special address, absent, inactive, active
(active byte 1 and 2), a trial date, and stored NaN, infinity and signed zero. Every output
word matches `selection::current_state` bit for bit. Ten one-byte code mutations are each
detected: both special branches, the active compare, three load offsets, the date offset, the
trial branch, the base offset and the 1.0 immediate. RE-010-node115-sub-account-handlers
reports the same reader result independently (zero settings for the two keys, otherwise a
stored override or the four defaults with level zero and factor 1).

**Quote `0x3c15ba0..0x3c16675`** (callers `0x4485d69`, `0x4488080`). The special users use rate
0 (`0x3c15c13`). An active entry (`byte [entry] != 0`) supplies `+0x08`/`+0x10`. With trial
date 0 it joins the default path at `0x3c15ce9`, which otherwise reads tracker `+0x68`/`+0x70`.
Input `+0x3c` set keeps lane 0 (cross), otherwise lane 1 (add). The legs are `(m, max(m, 1))`
for a rate that is not below zero and `(p, 1 - p)` with `p = min(m / (1 + m), 0.5)` for a
negative rate; with no multiplier `m = 0`, so both give `(0, 1)`. The discount from `0x3c17390`
scales both legs only when neither leg is negative. A notional with bit 63 set branches at
`0x3c15de5` to an `unwrap` panic at `0x3c1660d`. The fee is `(b + a) * f64(notional)`:
nonfinite gives 0, and finite values are clamped to `±2^63`, then truncated, with `i64::MAX`
above `2^63 - 1024`. The debit `max(fee, 0)` plus trial amount 0 goes to `+0x60`. The rebate,
`-fee` when `fee <= 0`, goes to `+0x68`. Between `0x3c15f81` and `0x3c1648b` the fee and debit
registers pass through the referral and distribution code. That flow is taken from
RE-010-node115-netting-fees, which interpreted it; it is not re-derived here.

**Fill caller.** `0x4485d6e..0x4485dd1` reads `+0x60` and `+0x68` of the output at `[rsp+0x2a0]`.
It stops at `0x44866df` when either value has bit 63 set, and computes `debit - rebate`.

### Inferences

- Field names come from schema strings checked as literals: `struct VipFees with 3 elements`
  (`0x5c8f72`), `ntl_cutoff`, `staking_keep_frac_for_referrer`, `struct MmFees with 2
  elements` (`0x5c8dd4`), `maker_fraction_cutoff`, `bps_of_max_supply_staked` and
  `weigh_spot_volume_double`. The mapping of names to offsets is inferred from use; the
  deserializers were not traced.
- Rate lane 0 is cross (taker) and lane 1 is add (maker). This follows from the names, from
  RE-010's cross flag set when the side index equals fill `+0x274`, and from MM rows changing
  only lanes 1 and 3. Lanes 2 and 3 are taken as spot cross and spot add from the base-rate
  field order used by `BaseFeeRates`.

### Point classification is not enough

The same fill gets a different charge depending only on selection. Cutoff
`5,000,000,009,999` floors to `500,000,000`, so a total of exactly that selects the tier even
though `500,000,000 * 10,000 < cutoff`. On notional `1,234,567,891`, this turns a base taker
debit of 555,555 (rate 0.00045) into 493,827 (rate 0.0004). The MM threshold for cutoff 0.005
and an exchange lane of `1,000,000,001` truncates `5,000,000.005` to `5,000,000`. A user whose
lane-0 share is below 0.005 therefore still gets the `-0.00001` add rate. As a maker on the same
notional, the user receives a 12,345 rebate (charge `-12,345`) instead of a 185,185 debit.

## Implementation and comparison

`src/node115-fees/src/selection.rs` is new independently authored MIT code, exported from
`lib.rs`. It contains `rolling_window`, `account_volume`, `aggregate_accounts`,
`exchange_volume`, `vip_index`, `mm_threshold`, `mm_index`, `stake_discount`, `stake_level_bps`,
`native_min`, `select_state` (which refuses an old active trial), `FeeState::differs_from`,
`current_state` (the one model of `0x3c18260` in the crate), `FeeStateMap::{current, update,
select_user, apply_user, perp_rate}`, `quote_standard_perp` and `PerpQuote::net_charge`.
`select_user` is the index gate: a key of the `+0x3ca0` index gets no records and its
selection closure is never called. Dates are
abstracted as i32 day numbers. The native key is a packed chrono date, and window underflow
returns `DateOverflow` instead of panicking. Cargo manifests and lockfiles are unchanged.

Correction to `src/node115-fees/src/lifecycle.rs`: `FeeLifecycleTracker::user_fee_state` used
to return the schedule base rates and `fee_scale = 1.0` for every user without a modeled
trial. `0x3c18260` instead returns an active entry's stored rates and factor. The tracker's
per-user state now has `fee_state: Option<FeeState>`, which `record_fee_state` sets as the
apply at `0x54c8213..0x54c827f` does. The reader goes through `current_state`. Special
users, absent users and users without a record keep their earlier results.

Second correction there: `start_fee_trial` took the current rates and stake level as
arguments, kept the trial in a separate `active_trial` field, scanned the stake rows with an
inclusive keep-last test, and `user_fee_state` reported a trial with `fee_scale = 1.0`. In
`0x3c18390` the trial reads the caller's record the way `0x3c18260` does: a stored entry's rates,
level, trial date and factor (`movq xmm0, [rax+0x78]` at `0x3c18471`), or the base rates,
level 0 and 1.0 from `0x4592b0` (`0x3c1849d`); a nonzero date is refused with `0x149`. The
level goes through the same stake scan as the selection (`0x3c18708..0x3c1874f`, a NaN
threshold does not stop it). Each linked user and then the caller get one record
(`0x3c188b0..0x3c18a46`) with the trial rates, the level, the request at `+0x30`, the old rates
at `+0x50`, the end date at `+0x70` and the saved factor at `+0x78` (`0x3c18916`, `0x3c18a46`).
These instructions are pinned by `RE-010-node115-fee-trial-dispatch/verify.py`. The model now
writes that record into `fee_state` and every read goes through `current_state`, so a record
written later without a trial date ends the trial. The expiry path is still unmapped; the
modeled `expire_trial_if_due` restores the old rates from `+0x50`.

`src/node115-fees/tests/tier_selection.rs` has sixteen tests; the sixteenth,
`volume_lanes_follow_the_interpreted_fill_writers`, belongs to
RE-004-node115-volume-maker-lane-115. They cover the window edges and
carries, spot doubling and DEX/sub-account sums, the exchange lane, the VIP floor boundary
through the taker/maker debit, the MM truncation and conversion boundaries through rebate and
charge, stake scan order and NaN rows, positive-only discount, min-blend NaN and signed zero,
special users, trial refusal, NaN change detection, and quote clamp, sign and panic edges. The
tenth runs the `reader.py` cases through the corrected lifecycle reader and carries the floored
VIP state from selection through that reader to the 493,827 taker debit. The eleventh runs the
six `selection_emu.py` index cases through `select_user`. An indexed user keeps the base taker
debit of 555,555, where the same lanes otherwise give 493,827. The twelfth asserts the fourteen
interpreted scan cases through `vip_index`, `mm_index`, `stake_level_bps`, `stake_discount` and
`select_state`. Forward VIP or MM scans, an inclusive stake stop and `select_user` without the
gate each fail a test. So does each of these `select_state` blend mutants: the VIP tier value
on every lane, on lanes 0 and 2 or on lane 0 only, the MM add on lanes 1 and 3, either blend
without the NaN test (`tier < current ? tier : current`), and a NaN tier rate taking a lane. The thirteenth starts a trial over a selected record with factor 0.25
and level 10 and a NaN stake row: the caller and its linked user hold the same record with
discount 0.07, factor 0.25 and the request and old rates in the trial part; a later record
without a trial date ends it, and a user without a record keeps factor 1.0. A trial factor of
1.0, the keep-last scan, level 0 or an unwritten linked user each fail a test.
`verify.py` recomputes the 28 boundary values used there (4 VIP, 9 MM, 13 quote, 2 level). It
uses the 1.0, 0.5, 10000.0, `±2^63`, `2^63-1024`, `2^64-2048`, `2^64` and u64-conversion
constants and the divisor read from the target. This is not a binary-equivalence claim.

The fourteenth reads `RE-004-node115-fee-trial-gate-115/cases.tsv`, 23 cases interpreted
through all of `0x3c18390`, and pins the `0x14b` gate at equality (review finding 1 on
`2cabc5964`) and in each lane alone (review finding 1 on `b844c3a77`). The fifteenth cross-checks `quote_standard_perp` against the quotes that
`RE-010-node115-netting-fees/quotes.py` interprets through `0x3c15ba0` (with `0x3c17390` and
`0x3c15810` as real code), the same vectors action-dispatch `Quotes::quote` is tested against.
71 of its 1,536 rows are in this model's scope: no trial date (an active record without one
rejoins at `0x3c16177`/`0x3c15ce9`), multiplier +0.0 (the operand `xorpd` gives an absent
multiplier at `0x3c15cfe`) and reduced byte `+0x10` clear. Their rate goes through
`FeeStateMap::perp_rate`, their referral discount through
`FeeLifecycleTracker::active_referral_discount`, and all 71 debits and rebates match
(28 zero, 25 debits, 18 rebates; 54 rows with a referrer, 4 special users). The guard that
skips the discount for a negative leg, the discount itself, a lane swap and an inclusive
`$25M` referral cap each fail that test; truncation is held by the boundary tests.

Third correction, in `src/node115-fees/src/tiers.rs`: `FeeSchedule::user_fee_rates` (see the
contradicted inferences under Results) is removed with `UserFeeRates`, `weighted_volume` and
`compute_trade_fee`/`TradeFeeBreakdown`, which only consumed its result (`credit.rs` models
fee credit from `0x46a6860`/`0x3c10000`). `FeeSchedule::select_state` maps the
schedule onto the 48-byte VIP rows (`tail` is `+0x28`, stored as the record factor), the MM
rows, the stake rows and the base rates, and calls `select_state`. Its one caller,
`fee_tiers_staking_referral_spot_and_builder_fees` in `tests/integration.rs`, uses a synthetic
schedule whose expected values follow from the observations above; nothing new is
interpreted. Spot `(600, 50)` doubled plus perp `(1_250, 50)` give lanes `(2_450, 150)`. The
total 2,600 reaches VIP tier 2 only through the `/ 10_000` cutoff. The MM threshold
truncates `0.03 * 81_667 = 2450.0099999999998` to 2,450, which lane 0 reaches although its
fraction is below 0.03. Stake level 0.1 keeps the equal row, so the factor is that tier's
`tail` 0.9 and the undoubled lanes keep tier 1 with 1.0. The referral discount applies in
`quote_standard_perp`: taker debit 26,880, maker rebate 3,000. Swapping the VIP cross/add
mapping, ignoring `tail`, dropping the MM add or the stake discount, the unscaled cutoff, the
maker-fraction compare and an inclusive stake stop each fail that test with an assertion.

## Results and limitations

- verify.py: 60 windows, 1,580 instructions, 7,528 bytes; 273 facts; complete direct-call
  sets (`0x3674670` 6, `0x3c15ba0` 2, `0x54c2af0` 1, `0x54c4510` 1, `0x54c7b10` 5,
  `0x5b33d50` 1, `0x5b359e0` 5); twin counts 1,127 identical, 163/42/6/1 explained;
  38/38 controls rejected. `reader.py`: 9 cases, 71 of 71 instructions interpreted, 10/10
  mutations detected. `selection_emu.py`: 20 cases on each function with equal results, 41 of
  41 gate instructions interpreted, 24 local decode sites, 24/24 mutations detected, each blend
  mutation changing exactly its aimed cases. Rust: 16/16 tests in `tier_selection` and 114/114
  in the crate, and rustfmt accepts the changed regions.
  On `a8f757224` Clippy reports the same four pre-existing lints in `open_order_cap.rs`,
  `reward_claim.rs` and `spot_balance.rs` with and without the third correction; none are in
  the files it changes.
- No progress gate is requested. The packet covers the no-trial standard perp path only.
- Unresolved: the meaning of volume lanes 0 and 1 (maker or taker); the trial branch
  `0x54c3d64..0x54c3ee5` and settlement `0x3cd7aa0`/`0x3f14bc0`; the staked amount
  (`0x54c3535..0x54c3a9d`) and supply source; the sums inside `0x5b012a0`/`0x5b015a0`; mode 2
  semantics and its DEX set (`dex+0x50` in {0, 18, 44, 53, 55, 58, 59, 60} or 108..109); the
  role of `0x2beafb0`, which also calls the window and `0x3c18260` and starts with the same
  index gate; the meaning of the `+0x3ca0` index. Its 20-byte keys and 20-byte values suggest
  a sub-account to master map: RE-010 packets see it reject StartFeeTrial (`0xea`) and
  sub-account creation (`0xe7`), and the selection then leaves an indexed account to the record
  its master's run writes for it as a sub-account. This is an inference, not established here.
- Contradicted earlier inferences:
  `src/node115-fees/src/tiers.rs::FeeSchedule::user_fee_rates` (labelled inference in
  RE-004-node115-fee-tiers-discounts, removed by the third correction) used forward
  replacement, `weighted >= ntl_cutoff`, an
  f64 maker-fraction compare, a keep-last stake scan and referral discount folded into stored
  rates. For increasing tables both scan orders pick the same rows. The unscaled cutoff, the
  replacement instead of the NaN-aware minimum, the maker-fraction compare and the folded
  referral discount differ from the observations above. The role labels
  `rate_limit_budget_scaled_vlm_fold_cgu_b/c` for `0x54c2af0`/`0x54c4510` in
  RE-004-node115-fees-closure are contradicted by the same evidence and left unmodified here.
- Next question: which lane does the fill path's volume writer credit to the maker? Trace the
  writer of the `+0x20`/`+0x28` daily rows from `0x44859a0`.
