# RE-001 node #115: duplicate-rejecting visitors of the question map (foundation-alt, Dec 24)

Component `foundation`. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
Static analysis and compilation only; nothing from the node is executed. No progress gate changes.

Question: RE-001-node115-alt-dec24-seqmap-pair-visitors left three visitors with 120-byte buckets open. Which build
inlines the bucket drop loop and still calls the value's drop glue?

## Result

Three complete `.eh_frame` functions, 4,046 bytes, 3,664 raw-equal before relocation. All bytes outside the recorded
relocation fields are equal; the `GOTTPOFF` fields of `RandomState::new()` are compared with the psABI IE-to-LE rewrite.

| Start | Bytes | Harness map | Reader |
|---|---:|---|---|
| 0x4700820 | 1,082 | Question, QuestionSpec | serde_json `StrRead` |
| 0x4701c90 | 1,466 | Question, QuestionSpec | byte string as a sequence |
| 0x470f750 | 1,498 | Question, QuestionSpec | rmp_serde slice array |

One build gives all three. With them every `visit_seq` of the 0x46f9490..0x4712692 cluster that the dupkey packets
listed as open is matched. RE-002-i3929-elf-question-seq had 0x4700820 at 2,594 bytes against 1,082.

## Observations

* In #115 the value's drop glue (0x46ee8f0, and 0x3d94d60 for the bucket) contains the drop of the first set and calls
  the drop of the second. The builds of the earlier packet called both, which made the glue small enough to be inlined
  into the visitor.
* The glue has the target's form when `BTreeSet<Outcome>` also has a consumer that takes one element at a time (feature
  `outcome-iter`, the device of RE-002-i3929-elf-question-seq). The tree walk is then shared and out of line, and the
  set's drop is short. Without that feature no tried build gave any of the three functions.
* As for the other maps of this cluster, the key hash and the value drop glue need other users (`map-lookups`,
  `value-drops`).

## Limits

* The map types are the harness's. They fix size, niche and drop glue; equal code does not prove a name.
* The features and the unit count are build devices found by search, not claims about where the node uses these maps.
* Direct calls must reach a #115 function start or a PLT stub. Callee identity, unwind records, LSDAs and the identity of
  the thread-local variable are not compared.
* The seven open visitors in 0x4ed74f0..0x4ee2877 are not covered here.

## Reproduce

From the repository root, rustc 1.95.0, pyelftools. `harness/Cargo.lock` has no registry entry. `--rebuild` compiles
the build of `builds.tsv` twice, each time with a new empty `CARGO_HOME`, and requires equal bodies and this census.

```sh
p=research/work-items/RE-001-node115-alt-dec24-question-visitors
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py --self-test --rebuild
python3 -m unittest tests/test_foundation_alt_dec24_question_visitors_115.py
```

`offline.log` holds the output.
