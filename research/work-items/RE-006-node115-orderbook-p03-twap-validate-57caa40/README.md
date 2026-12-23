# RE-006 node 115 · TWAP order validation 0x57caa40 and its copies 0x57ca550, 0x22e5c90

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `orderbook`. Result: two compiled
bodies (1,258 bytes each) whose bytes outside relocation fields **match** all three 1,258-byte FDEs; every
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

## Source and method

[lib.rs](lib.rs) is the model. `validate` is written once in a macro and instantiated for the two layouts
(`mx_l` for ExL, `mx_m` for ExM). Callees are `inline(never)` placeholders in their own modules; the state
structs are padded stand-ins with the observed field offsets, not claims about the real types. Two source forms
were needed to reach the #115 code, both found in other compiled packets of this repository:

* the class test `u8::from(row.kind < 3) | ex.k3 != 0` with a `u8` flag, as in
  RE-010-node115-selection-collectors (it parses as `(.. | ..) != 0` and gives `setb; or al,[mem]`);
* the saturating count `add(n, c)` with `let (x, o) = a.overflowing_add(b); if o { a.saturating_add(b) } else { x }`,
  as in RE-004-node115-spot-twap-compiled (it gives the `cmovb`/`cmovae` pair of #115).

[record.py](record.py) builds lib.rs as an rlib at 16 codegen units and links [main.rs](main.rs) with ThinLTO
(rustc 1.95.0, `-Crelocation-model=pie`, overflow checks on), compares `mx_l::validate` with 0x57caa40 and
`mx_m::validate` with 0x57ca550 and 0x22e5c90, cross-checks each target against the other layout's body, and binds
the relocation fields to #115 destinations (GOT slots resolved through their relative relocations).

## Comparison

| Target | Body | Bytes | Raw-equal | Non-relocation | Equal non-relocation | Relocation-qualified |
|---|---|---:|---:|---:|---:|---|
| 0x57caa40 | mx_l | 1,258 | 1,204 | 1,190 | 1,190 | yes |
| 0x57ca550 | mx_m | 1,258 | 1,205 | 1,190 | 1,190 | yes |
| 0x22e5c90 | mx_m | 1,258 | 1,199 | 1,190 | 1,190 | yes |

Cross-checks: the other layout's body has 1,178 of 1,190 equal non-relocation bytes for each target (not qualified),
so the field offsets tell the copies apart. Controls in compiled.json: 8 and 32 codegen units give the same result;
the class test with a `bool` flag `(row.kind < 3) | ex.k3` gives 1,262 bytes and the count loop with
`n.saturating_add(c)` gives 1,255 bytes (neither qualifies). Raw output: [offline.log](offline.log).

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
