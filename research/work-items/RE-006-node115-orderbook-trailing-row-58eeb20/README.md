# RE-006 #3915: display row of a resting trailing spot order, 0x58eeb20

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `orderbook`.

Question: which source gives the complete FDE [0x58eeb20,0x58ef281), so far registered with 1,459 of 1,889 equal bytes
([RE-006-node115-orderbook-p03-trailing-row-58eeb20](../RE-006-node115-orderbook-p03-trailing-row-58eeb20/))?

Result: **1,889 bytes, 1,687 raw equal, 1,657 of 1,657 outside 58 relocation fields**, with one compiler option for the crate
that holds the token table: `-Cllvm-args=-likely-branch-weight=1024` (LLVM default 2000). The row keeps its id, the old
candidate stays in it as `prior_candidate`.

## Observations

* Tag 2 forwards to the row of an ordinary order (0x58ecac0). Otherwise the row gets the coin name of the spot pair, the limit
  price and the size as floats, the condition text (0x5a20e80), the kind name (0x4497070) and the trigger price from the best
  price: less or plus an absolute distance, or scaled by one plus or minus a rate and rounded, at least one tick.
* The limit price is divided before the condition text is written, and one table of powers of ten serves sizes and prices. The
  sibling in info-api, 0x23e02c0 ([RE-012-info-spot-trailing-115](../RE-012-info-spot-trailing-115/)), divides late and has
  two copies of the table. Everything else is the same source.

## What decided the match

* The client id is copied before the kind name is asked for, and stored last. The earlier source read it in the row literal.
* The coin name is made by a function that takes the pair key by reference.
* Pair and token tables in a crate of their own (`l1/src/spot_meta.rs`). #115 has two copies of the panic location 590:25, so
  the pair lookup is reached in two ways: inlined into this crate for the coin name and the price, and through the crate's own
  function for the decimals of a size. With one copy LLVM merges the two failed lookups and the body is 16 bytes shorter.
* Token lookup in a crate of its own, compiled with the option above. With the default weight 18 bytes differ: two cold blocks
  (the failed token lookup and the saturated product) stand in the other order. The same option and value decide the same two
  blocks in 0x23e02c0. Whether the node was built with such an option or gets the order in another way is not known.

Four codegen units (16 give the same body). Names and types are ours.

## Operands

`verify.py` follows every field into the node and compares what the build has there; [offline.log](offline.log) lists the
results. All constants, the table, the texts and all seven panic locations (`l1/src/spot_meta.rs` 119:33, 590:25, 1055:9)
agree in content. Not reproduced here, and bound by address only: the ordinary row and the condition text (six-byte delegates
in this harness, their bodies are registered from other packets), the outcome lookup 0x3c087b0 and the kind name (external),
and the drop of the child rows 0x5956600, whose body differs because the row type is a layout stand-in.

The source is adapted from this repository's MIT files RE-006-i3915-trailing-price/mapped.rs and
RE-006-i3915-trigger-row/trigger.rs.

## Reproduce

```sh
d=research/work-items/RE-006-node115-orderbook-trailing-row-58eeb20
sh $d/build.sh work/trailing-row
python3 -B $d/verify.py --objects work/trailing-row/row
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_orderbook_trailing_row_58eeb20_115.py
```

Needs rustc 1.95.0 and pyelftools. No node code is run. No gate changes.
