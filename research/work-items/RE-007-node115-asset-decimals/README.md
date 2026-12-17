# RE-007 Oracle and book prices as decimals

Risk #3916, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does Rust source reproduce the function that reads one perp asset's oracle
and book price, and the collectors that call it for a whole dex? Addresses
are ELF virtual addresses in hex.

| Function | Body | Bytes | Equal outside relocations | Called from |
| --- | --- | ---: | ---: | --- |
| 22e4810 | `View::prices` | 1,135 | 1,035/1,035 | 234b760 |
| 5361cb0 | `View::prices` | 1,135 | 1,035/1,035 | 5b93f40, 5b9a9e0 |
| 5b93f40 | `Vec::from_iter` | 436 | 396/396 | 54b66b0 |
| 5b9a9e0 | `Vec::from_iter` | 436 | 396/396 | 54a9c70 |

The two price functions are the new result, 2,270 bytes. Both collectors
were already matched by
[RE-004](../RE-004-i3908-b8-conversions-and-errors/README.md) and are
compared here only as callers, without registering them again. The rest are
relocation fields, each checked against its target destination in
[records.json](records.json).

## Observations

* The argument is a block of four references: oracle rows, asset, books and
  perp metadata. The asset is read again after each call.
* The asset modulo 10,000 selects a 96-byte oracle row, whose first word is
  the price. A missing row panics at `oracle.rs:438:18`.
* The same index selects a 288-byte book. A missing one panics at
  `l1/src/books.rs:14:16`. The book's price comes from 38d26a0, which
  [RE-010](../RE-010-node115-reference-marks/README.md) describes.
* Each price is divided by ten to the power of six minus the size decimals,
  with the metadata guards of the
  [oracle prices](../RE-007-node115-oracle-decimal/README.md), and converted
  by `rust_decimal` 1.36.0. A failed conversion gives `None`.
* The oracle conversion is finished before the book is read.
* The result is three 20-byte optional decimals: oracle, book, and one that
  is always `None` here. Its purpose is unknown.
* The collectors make a 60-byte result for every row of a dex, in order.

## Source

[prices.rs](harness/src/prices.rs) holds the price function. Two modules
call it, so it stays out of line, and each yields one collector. The error
and its conversion helper are the oracle packet's crate.
[`Book::price`](harness/books/src/lib.rs) is a stand-in for 38d26a0 and is
not claimed. It must have side effects: after a read-only one the compiler
does not read the asset again.

The argument block is a struct passed by value. A closure capturing the same
references is compiled as a local function and omits the final
`mov rax, rbx`.

## Limits

* Type and field names are inferred. `match` and `.ok()` give the same bytes.
* 234b760, the 435-byte collector calling 22e4810, is not matched. Its
  allocation failure path is placed differently.
* Both collectors are instances of the same source, so which module stands
  for which address is arbitrary.
* Unwind tables are not compared. The converter, the drop functions and the
  book price are not claimed here.

## Reproduce

Needs rustc 1.95.0 and the crates in [Cargo.lock](harness/Cargo.lock), which
`cargo fetch --locked` provides. No target code is executed.

```sh
python3 research/work-items/RE-007-node115-asset-decimals/verify.py
cargo +1.95.0 test --offline --locked --target-dir work/target/asset-decimals \
  --manifest-path research/work-items/RE-007-node115-asset-decimals/harness/Cargo.toml
```
