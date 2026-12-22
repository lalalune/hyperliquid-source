# RE-008 #3929: keyed-map row decoders and `UniqueKeyState` decoders

Linux x86-64 hl-node #115 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. The node was read, never executed.

## Question

Which of the remaining MessagePack decoder functions, and the serde, rmp, core and alloc code inlined around
them, come out equal when the known record types are compiled together with the map rows of
`harness/l/src/rows.rs` and an optional order timestamp?

## Observations

* 332 functions (283,509 bytes) match 117 compiled bodies outside their relocation fields. 264,963 bytes are
  raw-equal, the rest lies in masked fields. `offline.log` lists every window.
* 61 of the functions take a `{pointer, length}` text operand, and each target text equals the harness text in
  full (6 of them hold `struct UniqueKeyState with 2 elements`, the rest serde and rmp messages). The other 271
  hold no such operand, so for them only code, layout and the operand classes of the shared census are compared.
* 67 first-party windows are `visit_map`/`visit_seq` of the `L1Map<K, V>` row reader, 6 are `UniqueKeyState`.
* An `Option<u64>` timestamp in `OrderCore` (`harness/l/src/book.rs`) gives the order rows of the node; with the
  `u64` of earlier harnesses the element is 8 bytes shorter (0x88 against 0x90 copied by `next_element`).
* 19 of these extents were registered as differing-callee copies (`node115-dcopy-*`) of other bodies. This
  packet compiles them from source, so these windows replace those rows and keep each as `prior_candidate`.

| Component | Dependency | Windows | Bytes |
| --- | --- | ---: | ---: |
| foundation | - | 73 | 76,431 |
| foundation | vendored-crates | 139 | 153,409 |
| foundation | rust-alloc | 46 | 39,494 |
| foundation | rust-core | 74 | 14,175 |

## Inference and limits

* The generic arguments in `symbol` are stand-ins. Types of equal layout compile to equal bodies, so a window
  credited to `L1Map<K, V>` shows the map decoder and the layout of `K` and `V`, not their names.
* Field names are established only where a compared text holds them.
* Field order decides inlining. In a derived sequence reader the readers of the first fields are inlined and
  those of later fields stay out of line, as in the #115 Exchange, BolePool and Locus readers. The stand-in parent
  ExchangeTail (harness/l/src/rows.rs) therefore lists eight records first and the records whose
  next_element::<T> is compared after them. ExchangeTail itself is not claimed.
* The field reader of a derived struct is shared by all its instances, so it is inlined when the struct has one
  instance. #115 keeps the field reader of RawSignatureTracker out of line in deserialize_newtype_struct for the
  VoteGlobalAction tracker (0x17f5f80 and copies); the harness gives it a second instance
  (RawTracker<ColdHardQuorumPolicy, UserNonce, Hash32, ..>) for that reason. It is a build device, not a claim.
* ActionDelayer has the six field names #115 reads, but the element of delayed_actions is a stand-in
  (IgnoredAny); its next_element::<ActionDelayer> window shows the record size only.
* Call targets are checked only to be function starts. Relocation fields stay masked.
* Candidates that failed the operand, text or attribution check, or were already registered, are not claimed.
* No gate changes.

## Replay from the repository root

    p=research/work-items/RE-008-node115-vendored-p02-decoders
    export CARGO_TARGET_DIR=$PWD/work/target-p02-decoders RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
    (cd $p/harness && cargo +1.95.0 build --release --offline --locked)
    python3 $p/census.py --verify --rebuild $CARGO_TARGET_DIR/release/deps
    python3 -B -m unittest -v tests/test_vendored_p02_decoders_115.py
