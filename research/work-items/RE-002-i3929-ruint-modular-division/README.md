# RE-002-i3929-ruint-modular-division

- **Issue**: #3929. **Target**: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Question**: which `ruint` functions are the large 256-bit modular-arithmetic bodies of #115?
- **Build**: rustc 1.95.0 (59807616e), release, thin LTO, overflow checks, `ruint = 1.20.1` pinned in `harness/Cargo.lock`.
- **Dependency**: these are upstream `ruint` code (tag `vendored-crates:ruint`), not first-party code.

## Result

2 complete FDEs without an earlier window match outside relocation operands: 15,386 bytes, 15,100 of them raw-equal.

- `0x43bfc80`, 8909 B: `_ZN5ruint7modular42_$LT$impl$u20$ruint..Uint$LT$_$C$_$GT$$GT$14mul_mod_by_ref17hf33b78c21b`
- `0x43c1f50`, 6477 B: `_ZN5ruint7modular42_$LT$impl$u20$ruint..Uint$LT$_$C$_$GT$$GT$21div_rem_bits_plus_one17h607`

The part list labels both functions `FromStr`. That label is only taken from a neighbouring function.

Library callee rows (same comparison as the pair-store packet): different length 1.

## Limits

- Only ruint 1.20.1 is recorded here. Which other ruint versions give the same bytes is not established by this packet.
- The harness calls `add_mod`, `mul_mod` and `pow_mod` on `Uint<256, 4>`. Which node functions call them is not established here.

## Replay

```sh
python3 research/work-items/RE-002-i3929-ruint-modular-division/census.py --verify
python3 research/work-items/RE-002-i3929-ruint-modular-division/census.py --verify --rebuild   # x86-64 Linux host with rustc 1.95.0
```

The raw output of the last run is in `offline.log`.
