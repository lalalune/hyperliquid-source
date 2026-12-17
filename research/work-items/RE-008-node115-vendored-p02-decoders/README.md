# RE-008 #3929: decoders of keyed maps, `UniqueKeyState`, `Context` and `GossipPriorityGasAuction`

Linux x86-64 hl-node #115 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. The node was read, never executed.

## Question

Which of the remaining MessagePack decoder functions, and the serde, core and alloc code inlined around them,
come out equal when the known record types are compiled together with `harness/l/src/rows.rs`, and with an
optional order timestamp?

## Observations

* 362 functions (325,418 bytes) match 126 compiled bodies outside their relocation fields. 303,543 bytes are
  raw-equal, the rest lies in masked fields. `offline.log` lists every window.
* 68 of the functions take a `{pointer, length}` text operand. Each target text equals the harness text in full,
  for example `struct Context with 13 elements`. The other 294 hold no such operand, so for them only code,
  layout and the operand classes of the shared census are compared.
* An `Option<u64>` timestamp in `OrderCore` (`harness/l/src/book.rs`) gives the order decoders of the node; with
  the `u64` of earlier harnesses the element is 8 bytes shorter (0x88 against 0x90 copied by `next_element`).

| Component | Dependency | Windows | Bytes |
| --- | --- | ---: | ---: |
| foundation | - | 80 | 82,574 |
| foundation | vendored-crates | 116 | 173,695 |
| foundation | rust-alloc | 53 | 41,419 |
| foundation | rust-core | 108 | 23,222 |
| l1-shared (`Context`) | - | 2 | 2,816 |
| consensus (`GossipPriorityGasAuction`) | - | 3 | 1,692 |

## Inference and limits

* The generic arguments in `symbol` are stand-ins. Types of equal layout compile to equal bodies, so a window
  credited to `L1Map<K, V>` shows the map decoder and the layout of `K` and `V`, not their names.
* Field names are established only where a compared text holds them.
* Call targets are checked only to be function starts. Relocation fields stay masked.
* Nine candidate functions of the first run failed the operand, text or attribution check and are not claimed.
* No gate changes.

## Replay from the repository root

    p=research/work-items/RE-008-node115-vendored-p02-decoders
    export CARGO_TARGET_DIR=$PWD/work/target-p02-decoders RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
    (cd $p/harness && cargo +1.95.0 build --release --offline --locked)
    python3 $p/census.py --verify --rebuild $CARGO_TARGET_DIR/release/deps
    python3 -B -m unittest -v tests/test_vendored_p02_decoders_115.py
