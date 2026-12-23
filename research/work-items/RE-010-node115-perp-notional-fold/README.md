# RE-010 #3919: perp order notional Map::try_fold step

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, ELF virtual addresses.
Static comparison only. Base bad2a076e0.

## Result

[probe.rs](probe.rs), built by [verify.py](verify.py) as a rustc 1.95.0 rlib
(opt-level 3, overflow checks, 16 codegen units), compiles one
`Map<slice::Iter<Request>, F>::try_fold` body. It matches both complete #115
FDEs outside relocation fields. Both windows were unregistered on main at the base.

| Window | Size | Raw-equal | Book lookup | Best bid/ask | L1Err drop (2nd, 3rd site) |
| --- | ---: | ---: | --- | --- | --- |
| 0x294c250 | 455 | 407 | 0x276e000 | 0x22f6370 | 0x29ec3c0 |
| 0x543f7c0 | 455 | 408 | 0x5b03ae0 | 0x50eaf10 | 0x5630000 |

2 windows, 910 bytes, 0 differences outside relocation fields ([offline.log](offline.log)).
Component exchange, dependency rust-core (core generic, closure body first-party), as for the
spot form 0x5440250 in RE-004-node115-wave20-fp-l1-census.

## Observations

- Callers: 0x234f1b0 calls 0x294c250 twice, 0x5ba3380 calls 0x543f7c0 twice. Both callers are
  registered `SpecFromIter` copies of RE-010-i3919-exchange-spot-collect (0x5b7db70 / 0x5b8b400).
- Per 72-byte request: kind (u32 at +0) must be 1, else tag 0x62. asset at +0x28, size at +8,
  limit price at +0x20. Clearinghouse vector length at Exchange+0x7d0 (layout A in both copies) is
  checked against asset / 10000. A miss panics through `Result::unwrap`. Its Location is
  `l1/src/dex_registry/clearinghouses.rs:11:29` (0x648b990).
- Then book(asset, exchange), the best-price reader on book+0xa8, and the midpoint test
  `bid == 0 | ask == 0 | bid.midpoint(ask) == 0`. A failed test gives tag 0x196 with the wire asset id:
  asset <= 9999 as is, asset <= 99,899,999 plus 100,000, else u32::MAX. Otherwise
  `max(mid, px).checked_mul(size)` must stay below i64::MAX, else tag 0x6d.
- The eager `ok_or(L1Err::UnknownPdi)` and `ok_or(L1Err::NotionalTooLarge)` temporaries are dropped
  through the out-of-line L1Err drop glue. The binary uses two code copies of that glue per function
  (0x44e0810 + 0x29ec3c0, 0x44e0810 + 0x5630000). Our build calls one `drop_in_place::<L1Err>`.
- Negative result (wire control in offline.log): writing the wire id as a range `match` gives a 450-byte body
  that does not match. The `u16::try_from` plus `core::hint::cold_path` form (as in
  RE-006-node115-orderbook-perp-place-closures/lib_pie.rs) gives 455/455.

## Inferences and unknowns

- The closure is the perp branch of the order-notional collection whose spot branch is
  RE-010-i3919-exchange-spot-collect. The original Rust names and the real book / best-price
  types are not known. book() and sides() are stand-ins: only their call boundary is modelled,
  and their own #115 bodies are not reproduced here.
- The error enum is the shared wave 20 model (RE-004-node115-wave20-fp-l1-census/harness/l1/src/err.rs).
- Relocation fields are compared as relocations. The destinations recorded in records.json are read
  from #115 and checked for kind (FDE start, GOT, PLT, constant bytes). They are not produced by linking.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-perp-notional-fold/verify.py --rebuild --self-test --wire-control
```
