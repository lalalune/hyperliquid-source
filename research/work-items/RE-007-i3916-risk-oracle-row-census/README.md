# RE-007: which oracle-row word each #115 risk operation reads (accessors oracle.rs:433 and oracle.rs:438), and where the timed price is used

- Component ID: risk (task RE-007, acceptance issue #3916, "mapped" criterion: oracle selection).
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation (a static census, re-derived by `census.py` from the pinned binary, with
  three mutation controls). Field names are not claimed; the unknowns are listed at the end.
- Scope: static reads of the 96-byte per-asset oracle rows and the call closures of seven fill,
  settlement, margin and liquidation entry points. No byte window is registered and no gate changes.

## Reproduce

```sh
python3 research/work-items/RE-007-i3916-risk-oracle-row-census/verify.py
```

Python 3.12.3, capstone 5.0.7 and `tools/x86_115.py` (`load_image` refuses any file but the pinned
#115 binary). Runs in about 5 s. `census.py --write` regenerates `census.tsv`. Raw output: `offline.log`.
No node process is executed.

## Method

1. Every `core::panic::Location` whose file is `l1/src/clearinghouse/oracle/oracle.rs` is decoded
   from its `R_X86_64_RELATIVE` file pointer: 33 records with five distinct line:column values
   (433:18 x19, 438:18 x11, 272:55, 335:25, 110:13).
2. Every rip-relative `lea` in `.text` that loads one of them is mapped to its `.eh_frame` FDE.
3. For the two bounds Locations (433:18, 438:18), every conditional branch into the panic block is
   found, and the first access through the stride-0x60 row index on the in-bounds path is
   recorded (the index forms seen are `lea r,[i+i*2]; shl r,5`, `lea r,[i*2]; add r,i; shl r,5`,
   a following `add base,r` and `add r,imm`, and up to two direct `jmp`s are followed).
4. Every call of the timed-price lookup 0x38bb170 (direct, or through GOT slot 0x64e78b0) is listed.
5. From each of seven entry points, the closure over direct calls, direct tail jumps and
   RELATIVE-resolved GOT calls is computed (FDE starts only).

## Evidence

**Accessor pairing (87 bounds sites, 0 violations).** Each of the 64 resolved sites bounded by
`oracle.rs:433:18` reads row word **+0x20** (59 functions). Each of the 19 sites bounded by
`oracle.rs:438:18` reads row word **+0x00** (16 functions). One 433 site is unresolved:
0x38b9f40 walks the rows with a strength-reduced pointer (bounds branch 0x38ba0a3), so its word is
not classified. The row index is `asset % 10000` (the `0x346dc5d63886594b` / `shr 0xb` /
`imul 0x2710` sequence before each check). In most sites the rows are the Vec whose pointer and
length are at +0x150 and +0x158 of the record in hand (e.g. 0x22e589f, 0x44892e3); 0x3beb700 gets
the Vec directly.

So `oracle.rs` has two inlined per-asset accessors, five source lines apart, one returning +0x20
and one returning +0x00. The `+0x00` readers (`census.tsv`):

| FDE | Note |
| --- | --- |
| 0x4488e00 | price-band gate (also reads +0x20): Main reference when no timed price ([price-band packet](../RE-007-i3916-risk-price-band-gate/README.md)) |
| 0x44868f0 | rest acceptance (also reads +0x20) |
| 0x24e5d00 | per-asset mark collection fold ([mark-collect](../RE-007-node115-risk-mark-collect/README.md)) |
| 0x4205370 | position-map walk (`position_map.rs:274`) |
| 0x2bdf8f0, 0x54a9c70, 0x54b66b0 | `begin_block` and its two twins |
| 0x22e4810, 0x5361cb0, 0x2774760, 0x57d68c0, 0x5b34d90, 0x5b39440, 0x5b73430, 0x5b99870, 0x38e8e40 | other callers, not identified here |

Every margin, valuation and liquidation function in the census reads **+0x20 only**:
0x3beb700 (available margin, `user_state.rs:89`), 0x3beb980 (cross-margin fold), 0x3db8470 and
0x44dcf80 (`clearinghouse.rs:179`), 0x4472010 (`clearinghouse.rs:1545`), 0x4473440
(`clearinghouse.rs:1639/1672`), 0x4473d10 (`clearinghouse.rs:214`), 0x447fe90
(`clearinghouse.rs:1224`), 0x446b840 and 0x447e810 (`position.rs:204`).

**Timed price (row +0x40, stamp +0x50..+0x58).** 0x38bb170 has 7 callers, all through GOT slot
0x64e78b0: 0x2bdf8f0 (`begin_block`) and its twins 0x54a9c70, 0x54b66b0; the price-band gate
0x4488e00; and three 2,225 B twins 0x2c4fe30, 0x55bd810, 0x55be0d0 (Location
`dex_registry/clearinghouses.rs:11:29`).

**Closures.** None of the seven closures reaches 0x38bb170 or any of its callers:

| Root | Functions | Register calls not followed | Row readers in closure |
| --- | ---: | ---: | --- |
| 0x44859a0 perp fill (`cl_trait.rs:287`) | 667 | 224 | +0x20: 0x3beb700, 0x3beb980, 0x4472010 |
| 0x447fe90 maker step (`clearinghouse.rs:1224`) | 585 | 175 | +0x20: 0x3beb700, 0x3beb980, 0x447fe90 |
| 0x4472010 post-charge margin (`clearinghouse.rs:1545`) | 648 | 218 | +0x20: 0x3beb700, 0x3beb980, 0x4472010 |
| 0x4473d10 margin and liquidation (`clearinghouse.rs:214`) | 781 | 373 | +0x20: 0x3beb700, 0x3beb980, 0x3db8470, 0x4473d10, 0x44dcf80 |
| 0x446c200 (`clearinghouse.rs:1832`) | 992 | 537 | +0x20: 0x3beb700, 0x3beb980, 0x446b840, 0x446c200, 0x4472010 |
| 0x3c0c8b0 spot fill settlement | 671 | 280 | none |
| 0x3c0e500 spot (`cl_trait.rs:717`) | 666 | 262 | none |

**Mutation controls** (`census.py --self-test`, in-memory copies of the #115 bytes), each detected:
the 433 read at 0x22e58b5 with displacement +0x20 changed to +0x28 (reported as a pairing
violation); the 438 Location `lea` at 0x448959f retargeted to a 433 Location (its two +0x00 reads
become violations); GOT slot 0x64e6d20 (0x3beb980, called by 0x4472010) pointed at 0x38bb170 (the
closure of 0x4472010 then reaches it, and the unmutated closure does not).

## Implementation and comparison

No Rust change. The census agrees with the existing models:
`Exchange::perp_price_allowed` ([price-band packet](../RE-007-i3916-risk-price-band-gate/README.md))
maps +0x00 to `order_caps.reference_prices` and +0x20 to `oracle_prices`, and the
[available-margin packet](../RE-007-node115-risk-available-margin/README.md) reads +0x20 at
`oracle.rs:433:18`. The two accessors are therefore distinct functions with fixed words, not one
accessor with a selector.

## Results and limitations

- Behaviour-relevant result: on #115 a stale or missing timed price cannot change fill,
  post-charge margin, maker, liquidation or spot settlement results through direct or GOT calls;
  it acts only in `begin_block`, the price-band gate and the three `clearinghouses.rs:11` twins.
  Margin and liquidation value positions with row word +0x20; a missing row is a bounds panic
  (`oracle.rs:433:18`), not a fallback.
- Not followed: calls through registers or vtables (counted per root above). A timed-price call
  through a vtable would not be seen; the census of direct and GOT callers of 0x38bb170 (7) is
  complete for those two call forms only.
- Pattern limits: reads that do not use one of the listed index forms are reported as
  `unresolved` (one site), not guessed.
- Field names (mark vs oracle) for +0x00 and +0x20 are not established here; that needs the
  writers. The non-bounds Locations 272:55 (0x38ba5d0, reads +0x40), 335:25 (0x38bb870) and
  110:13 (0x446bf60) are the next candidates for the update path.
- Next question: which function writes +0x00 and +0x20 (and +0x40 with its stamp), starting at
  0x38ba5d0 and 0x446bf60, and what does the 0x2c4fe30 twin family return with the timed price.
