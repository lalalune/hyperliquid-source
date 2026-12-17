# RE-010 #3919 · Perpetual batch fills and the next resting order

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The Rust batch path credited referral fees but left the two volume
counters read by resting-order admission unchanged. The original tests
in [rust.log](rust.log) show the subsequent order being refused, an
empty named-DEX volume array and two absent overflow reports.

## Evidence

* The calls at 0x2c3cd21 and 0x2c3cd5b enter the matching and fill
  paths. The latter calls 0x44896f0 through 0x64e5b40 at 0x2419ee5.
  The branch at 0x4489b38 skips fee processing for tag 2 and lands
  at 0x4489dbd before the user counter writes at 0x4489e9f (+0x50)
  and 0x4489ecf (+0x58). The open-order calculation at 0x2a82220
  reads both words. [Static replay](static.log) binds the calls, FDEs
  and counter accesses to the artifact.
* In the main DEX fixture a 10,000,000 notional fill at a quote price
  of 1.25 adds 1,250 to each counter. Starting from 499,998,750 scaled
  and 2,000 raw gives 500,000,000 and 3,250. With 1,000 open orders,
  the probe refuses 499,999,999 and admits 500,000,000.
* In the named DEX fixture with quote price 0.75 and scale 0.1, the
  writer adds 75 scaled and 750 raw per participant. The fee-exempt
  side skips both fee calls while retaining both volume updates. Each
  counter saturates independently and reports its own carry.
* Six in-memory controls move each store, change each carry result,
  bypass the exempt update or reverse the threshold decision. The
  script reuses the offline writer and admission interpreters. Key
  lookup, fee calls, reporting and surrounding state use synthetic
  fixtures and hooks. The counters and the threshold are probed
  separately. No captured program ran.

## Rust boundary and reproduction

`execute_perp_batch` credits each settled fill in `perp_fill_priority.rs`.
Update the two per-user counters in that drain, preserving the existing
price guard and the charged side's fee ordering. The separate direct
`execute_perp_limit` caller in `hl-node/src/trades.rs` already records
volume and does not enter the batch drain. The fixtures exercise the
credit helper and the subsequent admission query. They do not establish
whole-batch equivalence, all volume lanes or runtime behavior.

```sh
p=research/work-items/RE-010-node115-exchange-perp-distribution/batch-volume-3919
python3 -B "$p/replay.py" | diff -u "$p/static.log" -
cargo +1.95.0 test --locked --offline --manifest-path src/exchange/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
