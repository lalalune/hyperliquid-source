# RE-008 #3929: byte-sequence readers of `UniqueKeyState` and `MultiSigSigners`

Linux x86-64 hl-node #115 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. The node was read, never executed.

## Question

18 functions (7,644 bytes) had no comparison window although the harness of
RE-008-alt-top-state-trackers already compiles equal code for them. The earlier census left them out
because its attribution looked for field names, and these functions hold only the record name.
Do they read `UniqueKeyState` and `MultiSigSigners`?

## Observations

* The 18 functions match three compiled bodies outside their relocation fields: 6,953 of 7,644 bytes are
  raw-equal, the rest lies in masked fields. `offline.log` has the totals and `census.json` every window.
* Each function passes a `{pointer, length}` pair to serde `invalid_length`. The target pairs read
  `struct UniqueKeyState with 2 elements` (15 functions) and `struct MultiSigSigners with 2 elements` (3).
  Length and text equal those of the harness. The shared census checks only that such an operand lands in
  relocated data; `census.py` here adds the text comparison, so a record of the same shape but another name
  is rejected.
* The bodies are the derived `visit_seq` over a `SeqDeserializer` of bytes, which rmp-serde reaches when a
  record is stored as a byte string.

| Component | Windows | Bytes |
| --- | ---: | ---: |
| foundation (`UniqueKeyState`) | 15 | 6,072 |
| l1-shared (`MultiSigSigners`) | 3 | 1,572 |

## Inference and limits

* The record name and its two elements are established. The type arguments of `UniqueKeyState` are not: bodies
  for different arguments of equal layout are identical, so the arguments in `symbol` are stand-ins.
* Call targets are checked only to be function starts. Relocation fields stay masked.
* No gate changes.

## Replay from the repository root

    p=research/work-items/RE-008-node115-visitor-seq-names
    h=research/work-items/RE-008-alt-top-state-trackers/harness
    export CARGO_TARGET_DIR=$PWD/work/target-seq-names RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
    (cd $h && cargo +1.95.0 build --release --offline --locked)
    python3 $p/census.py --verify --rebuild $CARGO_TARGET_DIR/release/deps
    python3 -B -m unittest -v tests/test_visitor_seq_names_115.py
