# RE-010 · Descriptions of closed perpetual orders

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What is in the type-3 status after [maker removal](../RE-010-node115-exchange-perp-removal/)
or [taker closure](../RE-010-node115-exchange-perp-remainder/)? Rust
changes cover `src/exchange/src/{perp_status,perp_removal,perp_remainder,lib}.rs`,
`src/exchange/tests/trading.rs` and the resting terms retained in
`src/node115-orderbook/src/matching.rs`.

## Binary findings

* 0x23ecd9d..0x23ecda4 flips the input size-presence byte. 0x23eed0a
  copies it to slot +0x10c. A full-position request with size omitted
  therefore retains this flag even with a nonzero resolved quantity.
  0x23eed16 and 0x23eed26 write remaining and original lots to +0xe0
  and +0xe8. For a request of 800 capped at 500 with 500 traded the
  two fields are 0 and 800. For size omitted at a position of −500
  with no trades they are 500 and 500.
* The calls at 0x23cfcd0 and 0x23eedb6 reach 0x23db9b0. Its asset
  comes from book +0x110. The quotient by 10,000 must match metadata
  +0x50 and the remainder indexes 32-byte universe entries. 0x23dbb0c
  reads size decimals at +0x1d. Output +0x60 is price divided by
  10^(6−decimals). +0x68 and +0x88 are the two sizes divided by
  10^decimals. The conversions use the binary64 tables at 0x5ed748
  and 0x60d448. Zero sizes have their own paths.
* The description contains the symbol, N/A for an ordinary order,
  an empty child vector and the name selected by 0x4497070 via
  0x64e5a58. Both front-end and liquidation market executions use
  Market. On [rejection](../RE-010-node115-exchange-perp-order-ids/)
  the latter uses Limit. The ID and original order milliseconds land
  at +0x70/+0x78. Side, unspecified, reduce-only, optional client ID
  and time-in-force land at +0x90/+0x92/+0x93/+0x94/+0xa5.
* Both callers copy 168 bytes of the description to record +16.
  The additional bid word at description +0xa8 falls outside that
  copy. The event uses the current clock and user at +0xf0/+0xfc.
  0x23cfe3e copies the finalizer code to +0x110. 0x23eef27 writes
  1 for a closed taker. The Rust execution returns maker statuses
  in finalization order followed by the taker only on closure.

## Offline comparison

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-description/verify.py`
from the root with the offline Rust cache. The script pins FDEs and
edges, interprets the ordinary admission and ID path to 0x23ecd75,
then resumes at the size-flag inversion and 0x23eec7d with supplied
traded lots. The maker path uses the resulting synthetic slot as
the removal input at 0x23cfcba, advancing the event clock by one
second. Thus both callers run their actual description and record
writes. Allocation, byte copy and metadata lookup use local contracts.
This comparison skips matching and unlinking.

Of 1,810 records, 741 use the taker caller and 1,069 use removal.
1,431 have Limit and 379 Market. There are 173 unspecified sizes
and 898 client IDs. The Rust driver maps the ordinary status type
to tag 3, N/A and two zero fields. It compares scaled values by
bits and both clocks, users, IDs, live option payloads, symbols,
flags and codes exactly. Unused storage, pointers and padding are
excluded. Raw streams are in `work/exchange115/perp-description/`.
All 22 byte changes were detected. A side-to-client-tag edit was
initially invisible in case 9 where both bytes are one. Case 0
separates them. The empty-symbol fixture initially hit the interpreter
when reading zero bytes from the dangling pointer 1. The extractor
now checks length before reading the string.

Rust integration checks two maker removals, partial and complete
fills and the late count-limit close. This packet covers ordinary
childless records with no builder payload. Trigger children, builder
metadata, packed record serialization and continuous binary execution
through the whole exchange remain open. No progress gate changed.
