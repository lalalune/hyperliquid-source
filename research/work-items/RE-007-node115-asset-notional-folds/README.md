# RE-007 Per-asset notional folds and the open interest cap

Risk #3916, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does Rust source reproduce the two folds that sum price times size over the
assets of one dex, and the functions that call them? Addresses are ELF
virtual addresses in hex.

| Function | Role | Bytes | Equal outside relocations | Called from |
| --- | --- | ---: | ---: | --- |
| 37c0fd0 | sum, prices from a map or the mark | 861 | 829/829 | 44810d0 |
| 37c1480 | sum, one cached price or the mark | 616 | 588/588 | 44868f0, 44883f0 |
| 44810d0 | open interest, consuming a price map | 254 | 230/230 | slot 64eaac0 |
| 44883f0 | whether an asset is at its cap | 1,071 | 995/995 | slot 64e5a78 |

The other 160 bytes are relocation fields, each checked against its target
destination in [records.json](records.json). Both folds are
`Map::<Range<u64>, _>::try_fold`.

## Observations

* The asset is the dex index times 10,000 plus the local index. Both steps
  are checked, at `l1/src/asset/pdi.rs:32:14`.
* The mark is the word at +20 of the 96-byte oracle row for the local index,
  bounds checked at `l1/src/clearinghouse/oracle/oracle.rs:433:18`. It is
  only read when there is no override.
* The size comes from the map at +f0, by full asset.
* A negative price, or overflow of the product or the sum, returns `None`.
* The folds differ where the size is missing. 37c0fd0 uses size zero, so a
  negative price still fails the sum. 37c1480 adds zero without testing the
  price.

[RE-006](../RE-006-oi-cap-at-cap-test-115/README.md) specified 44883f0 and
37c1480 in Python and ran their bytes against it. This packet adds compiled
source. [The earlier 37c1480 packet](../RE-007-node115-risk-asset-ntl-fold/README.md)
has a 675-byte body for the 616-byte function and tests the price before the
missing size. This packet replaces its registered body.

## Source

[folds.rs](harness/src/folds.rs) holds all four. These details decide the
code:

* The folds run over `assets.map(notional)`, with the outer `try_fold`
  inlined. The closure is then a field next to the iterator and reaches the
  inner fold by reference. By value, every field load moves out of the loop.
* The size lookup copies the key and the value. With borrowed ones, the two
  ways to miss do not share a block.
* The cached price has a third word, so it takes 24 bytes of stack. The
  folds never read it; 44868f0 fills it from the order.
* The lookup is compiled in the same unit as the folds and has another user.
  The target keeps the deque capacity in a register across the call, but
  passes the key by reference. The tree's node iterator must be in another
  unit, or the two arms of the map's drop change places. Two codegen units
  give both.

## Limits

* Names are inferred. Prices and caps are held as signed words here; the
  source types may be unsigned with checked conversions. The type behind the
  niche at +378 is unknown, and only its `None` is tested.
* The outer `try_fold` is written out, and three uncompared functions give
  the folds and the node iterator a second user. The target has such users
  elsewhere.
* The lookup 45547e0, the node iterator 3908620, the map drop 44def00 and
  the unwind tables are not claimed here.

## Reproduce

Needs rustc 1.95.0 and the crates in [Cargo.lock](harness/Cargo.lock), which
`cargo fetch --locked` provides. No target code is executed.

```sh
python3 research/work-items/RE-007-node115-asset-notional-folds/verify.py
cargo +1.95.0 test --offline --locked --target-dir work/target/notionals \
  --manifest-path research/work-items/RE-007-node115-asset-notional-folds/harness/Cargo.toml
```

[offline.log](offline.log) is the verifier output.
