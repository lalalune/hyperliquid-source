# RE-004 · Writers of the order records of a book (#3908)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which of the uncovered serializer functions on the assets lists write
the resting, trigger and trailing-stop orders, and what do they write?

## Observations

* 19 complete functions (10,697 B) equal the rebuilt ones outside relocation
  fields; 10,018 B are raw-equal. `offline.log` holds the census.

| Function | Writer | Size | Copies |
|---|---|---:|---:|
| `UntriggeredOrder` | MessagePack into a byte vector | 496 | 6 |
| `UntriggeredOrder` | MessagePack through rmp-serde's fallible writer | 225 | 4 |
| field of type `OrderDescription` | byte vector, struct-map mode | 2,183 | 2 |
| field of type `OrderDescription` | fallible writer | 505 | 2 |
| field of type `Option<OrderBuilderInfo>` | fallible writer | 299 | 3 |
| field of type `Option<OrderBuilderInfo>` | byte vector, struct-map mode | 274 | 2 |

* `UntriggeredOrder` is a map with one entry. At 0x23fb1d0 tag value 2 selects
  key `"s"` and calls 0x2402ed0, the writer of the two-field record with keys
  `c` and `t`. Every other tag selects key `"t"` and calls 0x2d387e0, the writer
  of the four-field record with keys `a`, `b`, `c`, `r`.
  So `s` is the trigger order and `t` is the trailing stop. The decoder harness
  of RE-008-alt-exchange-book-multi has these two names the other way round.
  This packet does not change that harness or its windows.
* The four `OrderDescription` bodies hold the variant names inline and count as
  orderbook code. The five `Option<OrderBuilderInfo>` ones (1,445 B) write the key
  and call the record's writer, so they are registered as rmp-serde code.
* Fields equal to their default are left out of the record.

## Inference and limits

* Perp and spot orders compile to the same bodies here. The labels say
  `PerpMarket` because the census keeps one of the equal symbols. Which copy
  belongs to which market is not established.
* rmp-serde's plain and struct-map configurations also give equal bodies for
  `UntriggeredOrder`.
* Field names other than the keys above come from the decoder packets. The type
  names of the key and value newtypes are not visible in these bodies.
* The writers of the records inside are not reproduced: `TrailingStopOrder`
  0x2d387e0 and 0x2d38310, `TriggerOrder` 0x2402ed0, `Relationships` 0x260dfe0 and
  `OrderCore` 0x25dd010. `writers.py --near` lists both sizes and the instructions that
  differ in the two of equal length. The cause is not known.
* No gate changes.

## Replay from the repository root

```sh
p=research/work-items/RE-004-node115-order-record-writers
export CARGO_TARGET_DIR=$PWD/work/target-order-writers RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && cargo +1.95.0 build --release --offline --locked)
python3 $p/writers.py --verify --rebuild $CARGO_TARGET_DIR/release/deps
python3 $p/writers.py --links $CARGO_TARGET_DIR/release/deps
python3 $p/writers.py --near $CARGO_TARGET_DIR/release/deps
python3 -B -m unittest -v tests/test_assets_order_record_writers_115.py
```

The checker needs pyelftools. No captured program is executed. `--links` lists
every call target next to the callee of the rebuilt body, with its registered
label where it has one.
