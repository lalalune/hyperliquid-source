# RE-004 #3913 · Stake available for the fee discount

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `0ee8232312bfec0d37053642974f4b19167d9f33`. Fees-b, MIT. Static analysis only.

The [tier selection packet](../RE-004-node115-fee-tier-selection-115/README.md)
left the amount before the division as an input. The new Rust function
`node115_fees::selection::stake::level_for_user` resolves that input from
logical lookups and a completed collection result. The four tests in
`src/node115-fees/tests/linked_stake.rs` include a one-unit change to free
stake that changes a selected positive rate from 0.25 to 0.5 while preserving
the negative rate.

## Observations

ELF VAs, half-open FDEs. The previously bracketed driver at
`0x54c6f10..0x54c7b0b` calls 0x5b33240 at 0x54c726c. The calls at
0x5b332f2 and 0x5b3cf53 lead through 0x5b3cdf0 to the selector
`0x54c4510..0x54c5f28`. The other driver `0x54c7b10..0x54c870b`
calls 0x5b33d50 at 0x54c7e6c. The calls at 0x5b33e02 and 0x5b35b43
lead through 0x5b359e0 to `0x54c2af0..0x54c4508`. This establishes
fee attribution for the first driver independently of its neighbors.

The following sites use the second driver's selector. Add 0x1a20
for corresponding instructions in the other selector. The large exchange
field offsets below increase by 0xb70 in that layout.

* 0x54c35c9 and 0x54c362b check tag 2 of the +0x40a0 map and bypass the
  stake reads with zero. Tag 1 at 0x54c36c3 or 0x54c371c selects the next
  20 bytes as a single replacement address. The fallback at 0x54c374c
  uses the original key. The saved address supplies both the free lookup
  and the collector argument at stack +0x220.
* 0x54c3773 checks supply presence before the mode byte at +0xb9a.
  Mode 2 substitutes 10^17 even for a present zero. The call through
  0x64e7980 resolves to 0x4221a90 with +0xe78 and the chosen key.
  A zero result skips the free lookup and collector.
* The +0xfb0 map supplies R13 or zero (0x54c3953, 0x54c395d).
  The [collector](../RE-010-node115-exchange-stake-collector/README.md)
  at 0x5b7a610 (other selector 0x5b9c890) receives a status initialized
  to 0x1a2. A changed status at 0x54c39dc skips the sum, releases any
  partial allocation, and reaches 0x5630000 then the scan with level zero.
* The success loop at 0x54c3a30 adds each u64, reports each carry via
  0x64e4ea8, and saturates. The Location at 0x64b6618 resolves to
  l1/src/qtys/mod.rs 835:1. SUB and CMOVAE at 0x54c3a78 floor the excess
  of requirements over free stake at zero. The empty vector jumps to
  0x54c42fc for a zero deduction. SUB at 0x54c3a9d deducts the excess
  from delegation. Borrow or zero denominator leaves zero without another
  report. Otherwise the unsigned conversions precede division and scaling
  by 10,000. The discount scan still runs for a zero level.

The labels delegated, free, supply and linked are interpretations following
the [exchange inputs](../RE-010-node115-exchange-stake-inputs/README.md)
and the tier selector. The callbacks abstract the maps and collector.
Their internal errors, unwinding and allocation are outside this model.

## Reference and build evidence

[records.json](records.json) binds 140 calls and 174 RIP-relative references
in four complete FDEs. The sole direct PLT destination, 0x63f0a50, is
_Unwind_Resume through slot 0x64ee178. Both selectors have six references to
their own five-entry VIP table (0x926a1c or 0x926a30). The verifier checks
each signed offset, seven constants, both lazy initializer pointers and
state words, both once vtable headers and four method pointers, GOT targets
and Location strings. These are target observations. Callee bodies, method
semantics and whole-component data equivalence remain open.

The 2021-edition harness uses the integrated fees library (edition 2024),
rustc 1.95.0, opt-level 3, checked overflow, ThinLTO and tikv-jemallocator
0.6.0. Two clean offline builds reproduce the 319-byte STT_FUNC for
successful collection with direct inputs. The object constants match
0x451210, 0x450170 and 0x459380 (8 + 16 + 8 bytes). The recording sink
calls RawVec::grow_one. The node reports via the GOT. The probe has no
map traversal or vector cleanup. Its bytes are retained unchanged without
masks or placement. No aligned comparison, twin credit, new window,
denominator or gate change. Next recover the parallel result merge in
the 3,067-byte driver pair.

## Replay

From the repository root with Python 3.12, Capstone 5.0.7, pyelftools 0.33
and GNU binutils 2.42. [Offline log](offline.log) includes rebuilds, the
Rust results and corruption controls.

```sh
p=research/work-items/RE-004-i3913-b-stake
python3 -B "$p/verify.py" --build
python3 -B "$p/verify.py"
CARGO_TARGET_DIR=work/fees-b2/tests cargo +1.95.0 test --locked --offline --manifest-path src/node115-fees/Cargo.toml
python3 -B -m unittest -v tests.test_fees_i3913_b_stake_115
objdump -d -Mintel --start-address=0x54c2af0 --stop-address=0x54c5f28 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x54c6f10 --stop-address=0x54c870b artifacts/node/115/hl-node
readelf -rW artifacts/node/115/hl-node | grep 64ee178
sha256sum -c "$p/MANIFEST.sha256"
```
