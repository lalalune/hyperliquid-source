# RE-001 #3906 · Partial: two L1Map row visitors over a byte sequence (MessagePack bytes), 0x59c80f0 and 0x59c87e0

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: do any uncompared functions on the foundation part lists come out of an existing harness unchanged? A census of
all foundation part lists against my builds of three harnesses found these two in the fam-a state harness.

## Result

**2 functions, 2,206 bytes are registered here, equal to #115 outside relocation fields** (2,074 bytes raw-equal), each
with an equal unwind record. Bodies in [bodies.bin](bodies.bin), records in [census.json](census.json), all outputs in
[offline.log](offline.log). No new harness: [build.sh](build.sh) builds the state harness of
[RE-008-fam-a-order-decoders](../RE-008-fam-a-order-decoders/README.md) with feature second.

| start | bytes | compiled symbol (names.tsv) | #115 caller | registered as |
| --- | ---: | --- | --- | --- |
| 0x59c80f0 | 1,103 | L1Map Rows<User, BookUserState<PerpMarket>> visit_seq over SeqDeserializer of u8 | call at 0x4944728 | foundation |
| 0x59c87e0 | 1,103 | same body | call at 0x48e7648 | foundation |

## Observed, inferred, unknown

* Observed: the body equals both #115 functions outside relocation fields and passes the shared census operand checks;
  unwind records are equal. In this build the PerpMarket and SpotMarket instances of the visitor have this body, and no other
  K/V instance of the same length does (offline.log counts 2 symbols).
* Inferred: the #115 functions read rows of BookUserState-shaped values keyed by User. The census compares call targets
  only as function starts, so the type is inferred from the code shape, and which copy is Perp or Spot is not established.
  This is the generic L1Map visitor (foundation type), reached when MessagePack bytes are handed to the map reader as a
  byte sequence; registered as foundation like the other L1Map visitors.
* Unknown: relocation field values (masked, not produced by a link).
* For other workers: both functions are on the foundation-lead and foundation-p08 lists.

## Reproduce

```sh
p=research/work-items/RE-001-node115-foundation-p07-fam-a-bytes-rows
d=SOME_EMPTY_DIR
bash $p/build.sh $d
python3 -B $p/census.py --verify --rebuild $d/x86_64-unknown-linux-gnu/release/deps
python3 -B -m unittest tests/test_foundation_p07_fam_a_bytes_rows_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

No captured code was run.
