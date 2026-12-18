# RE-010: gas auction change writers of the validator vote (#3912)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. Static comparison only; no captured program was run.

## Result

`derive(Serialize)` on the recovered `GasAuctionChange` types reproduces seven whole functions, 1,821
bytes, outside their relocation fields. 1,548 bytes are raw-equal (`offline.log`). No gate changes.

| Function | Bytes | Addresses | Build |
| --- | ---: | --- | --- |
| `<GasAuctionChange as Serialize>::serialize` into buffered `Content` | 267 | 0x28e7230, 0x28e7340, 0x53afd90, 0x53afea0 | 2 codegen units |
| `<Option<Unvalidated<NonZeroU64>> as Serialize>::serialize` into `Content` (serde_core generic, tagged `vendored-crates`) | 251 | 0x25bdfd0, 0x466fd10, 0x50a3140 | 1 codegen unit |

The four 267-byte windows reuse one compiled body. In #115 each calls its own parameter writer:
0x28e7230 calls 0x28de9d0, 0x28e7340 calls 0x28dde70, 0x53afd90 calls 0x53a8470 and 0x53afea0 calls
0x53a7cd0. Our build has a single `GasAuctionChangeParams` writer at that call. The census records the
call target of every window (`calls`).

## Observations

* 0x53afea0 passes the name `GasAuctionChange` (16 bytes) and the variant names `D` (index 0) and `E`
  (index 1) to the `Content` serializer, then calls 0x53a7cd0 for the payload of `E`.
* 0x53a7cd0 starts a struct named `GasAuctionChangeParams` (22 bytes) with four fields: `d`, `s`, `i`, `m`.
  It reads `d` and `i` as one 64-bit word and passes them to 0x50a3140, which writes `None` for zero and
  otherwise a `u64` inside a newtype named `Unvalidated`. Hence `Option<Unvalidated<NonZeroU64>>`.
* 0x50a3140 is also called by 0x50b27e0 and 0x50b2aa0, the struct-variant field writers that the vote
  enum uses for `N { s, j }`. These two fields have the same type.
* `s` goes through a field writer that calls the `Option<Unvalidated<u64>>` writer 0x50a3040 with two
  words. `m` goes through a writer of `Unvalidated<u64>`.

## Inferences

* `GasAuctionChange` is `{ D, E(GasAuctionChangeParams) }`. The `vote_global` source in
  `src/node115-alt-trading-action-serialize` has `{ D(params), E }` and `u32` fields; they are corrected
  here, not in that crate (its owner was told, see the action-wire notes).
* The single-argument form of 0x50a3140 (the value in `rsi`, not a pointer) appears only when every
  caller is in the same codegen unit, which is why it needs the one-unit build.

## Unknowns and limits

* The parameter writers 0x53a7cd0 (979 B), 0x53a8470 (818 B), 0x28dde70 and 0x28de9d0 remain unmatched.
  The target inlines the field writers of `d` and `i` there but calls those of `s` and `m`; with one unit
  our build inlines all four, and with two units it calls the `Option` writer through a pointer.
* `Probe` and `Probe2` in the harness are not target variants. They give the writers the extra callers
  that the target has.
* What the letters stand for is unknown. Unwind records were not compared.

## Replay

```sh
p=research/work-items/RE-010-node115-gas-auction-change
bash $p/replay.sh work/gas-auction
python3 $p/match.py --verify --rebuild work/gas-auction/merged
python3 -B -m unittest -v tests.test_gas_auction_change_115
```
