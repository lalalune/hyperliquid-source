# RE-001 #3906 · Partial: the two Vec<Entry<BookOrder<_>>> JSON visitors under the book-order Slab readers

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which functions sit between the two 4,210-byte book-order Slab JSON readers and their slab Entry readers, and
does an existing harness reproduce them?

## Result

**2 functions, 1,054 bytes are registered here, equal to #115 outside relocation fields** (976 bytes raw-equal), each with
an equal unwind record. Bodies in [bodies.bin](bodies.bin), records in [census.json](census.json), all outputs in
[offline.log](offline.log). No new harness: [build.sh](build.sh) builds the harness of
[RE-001-node115-foundation-p07-json-newtype-maps](../RE-001-node115-foundation-p07-json-newtype-maps/README.md).

| start | bytes | harness symbol (names.tsv) | market (from RE-006-json-orders-1ebf600) | registered as |
| --- | ---: | --- | --- | --- |
| 0x38a1f30 | 527 | VecVisitor<Entry<BookOrder<_>>>::visit_seq over serde_json SeqAccess<StrRead> | Spot, under Slab reader 0x409f820 | foundation / vendored-crates |
| 0x38a5f50 | 527 | same body | Perp, under Slab reader 0x4003100 | foundation / vendored-crates |

## Observed, inferred, unknown

* Observed: one compiled body (the Spot and Perp instances of the harness are identical) equals both #115 functions outside
  relocation fields and passes the shared JSON census operand checks (call and data destinations compared by target);
  unwind records are equal. 0x38a1f30 calls the Entry reader 0x4219a10 and 0x38a5f50 calls 0x4219d90 (direct calls in
  #115, see the chain table of [RE-006-json-orders-1ebf600](../RE-006-json-orders-1ebf600/README.md)).
* Inferred: the Spot / Perp names come from RE-006-json-orders-1ebf600 (which BookOrder reader each chain reaches), not
  from this build. The code is the generic serde_core Vec visitor, so it keeps the dependency tag vendored-crates.
* Negative (offline.log): the Entry readers themselves (0x4219a10, 893 B; 0x4219d90, 939 B) are not reproduced; the derived
  `Entry<BookOrder<_>>` readers of this build are 981 B. Not registered.
* Unknown: relocation field values (masked, not produced by a link).

## Reproduce

```sh
p=research/work-items/RE-001-node115-foundation-p07-entry-vec-visitors
d=SOME_EMPTY_DIR
bash $p/build.sh $d
python3 -B $p/census.py --verify --rebuild $d/release/deps
python3 -B -m unittest tests/test_foundation_p07_entry_vec_visitors_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

No captured code was run.
