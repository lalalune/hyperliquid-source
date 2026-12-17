# RE-007 Oracle prices as decimals

Risk #3916, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does Rust source reproduce the functions around the panic Location
`l1/src/clearinghouse/oracle/oracle.rs:438:18` that turn a dex's oracle
prices into decimals? Addresses are ELF virtual addresses in hex.

| Function | Body | Bytes | Equal outside relocations | Called from |
| --- | --- | ---: | ---: | --- |
| 5b73430 | `Vec::from_iter` | 1,038 | 934/934 | 54b66b0 |
| 5b99870 | `Vec::from_iter` | 1,038 | 934/934 | 54a9c70 |
| 57d68c0 | `FnMut::call_mut` | 559 | 503/503 | 5b73430, 5b99870 |
| 2774760 | `FnMut::call_mut` | 559 | 503/503 | 2357a10 |

Total 3,194 bytes from two compiled bodies of one source function. The rest
are relocation fields, each checked against its target destination in
[records.json](records.json).

## Observations

* The collectors walk a dex's rows in order. An asset is the dex at
  metadata +50 times 10,000 plus the row index. Overflow panics at
  `l1/src/asset/pdi.rs:32:14`.
* The asset modulo 10,000 selects a 96-byte oracle row, whose first word is
  the price. A missing row panics at the Location above.
* The asset divided by 10,000 must equal the metadata's dex, and the index
  must be listed. Otherwise an `unwrap` panics at
  `l1/src/perp_meta.rs:163:38`.
* The price is divided by ten to the power of six minus the size decimals.
  Seven or more panics at `perp_meta.rs:287:28`. The exponent indexes 256
  doubles, equal to the source's table in both target copies.
* `rust_decimal` 1.36.0 converts the quotient. Assets whose conversion
  fails are left out, and the error is discarded.
* The error (kind b0) is built before the conversion result is checked and
  dropped on success by 42320d0. The failure path drops it through another
  copy. Run on all three, the tag decoder of the matched
  [error drop glue](../RE-005-node115-error-drop-glue/README.md) groups the
  418 kinds exactly as it does for that glue.
* The error's stack slots fit 70 bytes aligned to 10, as in the
  [mark inserts](../RE-007-node115-mark-inserts/README.md). A 78-byte model
  moves nine bytes of stack offsets in the collectors.

[RE-001](../RE-001-node115-oracle-selector-conversion/README.md) first
decoded the guards and result layout of 2774760.

## Source

[oracle.rs](harness/src/oracle.rs) holds `Oracle::prices`. The conversion
helper and the error are in a [second crate](harness/error/src/lib.rs),
because the two drops are separate copies. The error layout comes from the
glue packet. Both crates drop the error in several places, so its glue
stays out of line.

The local index is computed before the oracle rows are read. Reading the
rows first moves the load in both bodies.

## Limits

* Type and field names are inferred. `.ok()?` and `.ok().map(..)` give the
  same bytes.
* 2357a10, the 749-byte collector calling 2774760, is not matched. Four
  codegen units give its instructions and length, but two stack slots
  differ.
* Unwind tables are not compared. The converter, the drop functions and the
  vector growth function are not claimed here.

## Reproduce

Needs rustc 1.95.0 and the crates in [Cargo.lock](harness/Cargo.lock), which
`cargo fetch --locked` provides. No target code is executed.

```sh
python3 research/work-items/RE-007-node115-oracle-decimal/verify.py
cargo +1.95.0 test --offline --locked --target-dir work/target/oracle-decimal \
  --manifest-path research/work-items/RE-007-node115-oracle-decimal/harness/Cargo.toml
```
