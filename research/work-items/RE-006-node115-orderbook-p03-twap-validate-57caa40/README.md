# RE-006 node 115 · TWAP order validation 0x57caa40, its copies 0x57ca550, 0x22e5c90 and the perp twin 0x57caf30

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `orderbook`. Result: three compiled
bodies (two of 1,258 bytes, one of 1,518) whose bytes outside relocation fields **match** the four FDEs; every
relocation field binds one source symbol to one distinct #115 destination. Not raw-equal: the relocation fields hold
the build's own displacements.

## Observations

* 0x57caa40 (called from 0x556d0b0), 0x57ca550 (from 0x556caa0) and 0x22e5c90 (from 0x2c2e230) are three 1,258-byte
  FDEs. 0x57ca550 and 0x22e5c90 read the state fields above +0x3a00 at offsets 0xb70 lower than 0x57caa40
  (+0x456c/+0x456d flags, dex vector +0x4630, books +0x4648, TWAP map +0x4858 in the 0x57caa40 layout).
* Order of checks (0x57caa40 addresses): TWAP enabled byte +0x456d, else error tag 0xdd; minutes (order +0x48)
  outside 5..=10080 gives 0xd1 with the minutes; size from wire 0x593da30; spot user check 0x5af1ba0; price lookup
  (GOT); one combined overflow test of price x size and x10 gives 0x6d; for an order whose first word is not
  0x8000000000000001, flag +0x456c (else 0xdc) and the selection check 0x51a9d70; user row 0x55e8cb0; class byte
  +0x3c: class 4 is exempt when +0x7b8 is set, other classes when class < 3 or +0x7b9 is non-zero; otherwise the
  open-TWAP count 0x5a1d230 plus 0x5a1d500 for every 0x200-byte dex (map at +0x188), compared with +0x780 (0xd2);
  notional below 1e10 gives 0xd7 (100.0, asset name), above 5e14 gives 0xd8 (5e6, asset name); activation
  0x55ff970 (error 0x78 with its byte).
* 0x22e5c90 calls a different helper set (0x29aea00, 0x22e7f80, 0x2a8a770, 0x292a0c0, 0x2d35520, 0x2d357d0,
  0x2308120, 0x2c6f290) at the same offsets where 0x57ca550 calls 0x593da30, 0x5af1960, 0x55e8c30, 0x51a9d70,
  0x5a1d230, 0x5a1d500, 0x57e1600, 0x55ff9e0. [compiled.json](compiled.json) lists every binding.
* 0x57caf30 (1,518 bytes, also called from 0x556d0b0) is the perp twin on the 0x57caa40 layout: perp dex
  asset / 10000 from the 0x510-byte vector at +0x1330 (`ok_or(0x156).unwrap()`, the unused error dropped by
  0x44e0810), size from wire inlined (pdi at dex +0x50, sz decimals at universe row +0x1d, error 0x6a), HIP-3 check
  0x5aed4a0, a bound check of the 0x200-byte dex vector (`ok_or(0x156).unwrap()`, drop 0x42320d0) and the oracle
  price at dex +0x148 vector element +0x20, then the same overflow, selection (0x51aa240), class and count steps as
  the spot function, notional below 1e8 gives 0xd5 (100.0), the cap from a GOT call (dex, None, asset, 10) gives 0xd6
  (cap / 1e6) when exceeded, activation 0x55ff970.

## Source and method

[lib.rs](lib.rs) is the model. `validate` is written once in a macro and instantiated for the two layouts
(`mx_l` for ExL, `mx_m` for ExM). Callees are `inline(never)` placeholders in their own modules; the state
structs are padded stand-ins with the observed field offsets, not claims about the real types. Two source forms
were needed to reach the #115 spot code, both found in other compiled packets of this repository:

* the class test `u8::from(row.kind < 3) | ex.k3 != 0` with a `u8` flag, as in
  RE-010-node115-selection-collectors (it parses as `(.. | ..) != 0` and gives `setb; or al,[mem]`);
* the saturating count `add(n, c)` with `let (x, o) = a.overflowing_add(b); if o { a.saturating_add(b) } else { x }`,
  as in RE-004-node115-spot-twap-compiled (it gives the `cmovb`/`cmovae` pair of #115).

The perp twin `validate_perp` needed four more choices, each shown by a control: the size lookup computes the
index inside the pdi branch (otherwise LLVM speculates the bounds check, as #115 does in its standalone
`px_from_wire` 0x593d920); `perp_dex` and `oracle_px` are plain functions in their own modules, so the three
error drops are three distinct copies as in #115; the state holds a `Cell<u64>`, so `&ExL` is not
`noalias readonly` and the dex vector is reloaded after calls as in #115 (the real state's interior-mutable field
is not identified); the cap call takes `Option<[u8; 20]>` by value (a stack byte 0 in #115).

[record.py](record.py) builds lib.rs as an rlib at 16 codegen units and links [main.rs](main.rs) with ThinLTO
(rustc 1.95.0, `-Crelocation-model=pie`, overflow checks on), compares `mx_l::validate` with 0x57caa40,
`mx_m::validate` with 0x57ca550 and 0x22e5c90 and `mx_l::validate_perp` with 0x57caf30, cross-checks each target against the other layout's body, and binds
the relocation fields to #115 destinations (GOT slots resolved through their relative relocations).

## Comparison

| Target | Body | Bytes | Raw-equal | Non-relocation | Equal non-relocation | Relocation-qualified |
|---|---|---:|---:|---:|---:|---|
| 0x57caa40 | mx_l | 1,258 | 1,204 | 1,190 | 1,190 | yes |
| 0x57ca550 | mx_m | 1,258 | 1,205 | 1,190 | 1,190 | yes |
| 0x22e5c90 | mx_m | 1,258 | 1,199 | 1,190 | 1,190 | yes |
| 0x57caf30 | perp | 1,518 | 1,426 | 1,406 | 1,406 | yes |

Cross-checks: the other layout's body has 1,178 of 1,190 equal non-relocation bytes for each target (not qualified),
so the field offsets tell the copies apart. Controls in compiled.json: 8 and 32 codegen units give the same result;
the class test with a `bool` flag `(row.kind < 3) | ex.k3` gives 1,262 bytes (perp 1,522) and the count loop with
`n.saturating_add(c)` gives 1,255 bytes (perp 1,515); neither qualifies. For the perp twin: `&None` for the cap owner gives
1,515 bytes, no `Cell` 1,514 and the index computed before the pdi test 1,527 (none qualifies; the spot bodies
still qualify in those three builds). Raw output: [offline.log](offline.log).

## Unknowns

* Names and real types of the state, the order, the callees and the error enum (tags are #115 values).
* 0x57ca550 and 0x22e5c90 share one compiled body although their callees differ; which crate or build unit the
  0x22e5c90 copy belongs to is not established here.

## Replay

On Linux x86-64 with rustc 1.95.0:

```sh
python3 research/work-items/RE-006-node115-orderbook-p03-twap-validate-57caa40/record.py --out <scratch dir>
```

Add `--write` to rewrite bodies.bin and compiled.json. Keep `--out` outside the repository.
