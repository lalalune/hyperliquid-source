# RE-001 node #115: FxHash SeqMap duplicate-key visitors, rustc-hash 2.1.0 (#3906)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only; nothing from the node is executed.

## Result

Eight complete `.eh_frame` functions of #115 (6,226 bytes, 5,532 raw-equal before relocation) equal post-ThinLTO bodies
of `Pairs::visit_seq` for the FxHash-keyed duplicate-rejecting map `FastSeqMap<K, V>` (= `SeqMap<K, V, FxBuildHasher>`).
Every byte outside the recorded relocation fields is equal. None was registered at census time.

| Start | Bytes | Map (from element size and insert callee) | Reader |
|---|---:|---|---|
| 0x2b4f890 | 833 | FastSeqMap<Oid, BookOrderKey> | rmp_serde bin bytes as a sequence |
| 0x2b59120 | 598 | FastSeqMap<Oid, Cloid> | pair sequence (serde_json) |
| 0x2b5cfb0 | 827 | FastSeqMap<Oid, Cloid> | pair sequence |
| 0x2b5ff90 | 855 | FastSeqMap<Oid, Cloid> | rmp_serde bin bytes as a sequence |
| 0x46ffe60 | 833 | as 0x2b4f890 (second band) | rmp_serde bin bytes as a sequence |
| 0x4701930 | 855 | as 0x2b5ff90 (second band) | rmp_serde bin bytes as a sequence |
| 0x470ba30 | 598 | as 0x2b59120 (second band) | pair sequence |
| 0x470c490 | 827 | as 0x2b5cfb0 (second band) | pair sequence |

The four second-band functions have the same compiled body as their first-band twin; each address fits exactly one
harness body (`fits` = 1 in census.json).

## What made them match

* Observation: the build of `RE-001-node115-foundation-seqmap-json-visitors` (rustc-hash 2.1.1) gives these four
  shapes with every instruction equal except one: the inlined `FxHasher::finish` rotates by 26 (`rol rdx,0x1a`), #115
  rotates by 20 (`rol rdx,0x14`). See offline.log.
* Observation: all 102 FxHash multiply sites in #115 (constant 0xf1357aea2e62a9c5 followed by a rotate) rotate by 20
  (offline.log, scan). rustc-hash 2.1.0 has `ROTATE = 20`; 2.1.1 changed it to 26 (the only source difference besides
  test vectors). Inference: #115 links rustc-hash 2.1.0.
* Change: this packet is the seqmap-json harness with `rustc-hash` patched to
  `src/node115-base/vendor/rustc-hash-2.1.0` (copied unmodified from the crates.io release) and the lockfile entry
  set to 2.1.0. Nothing else differs.
* Unknown: the key and value types are stand-ins of the library (Oid u64, Cloid [u8; 16], BookOrderKey usize); they
  fix layout, not the original names. Which original field each instance serves is not proved.

## Not matched

The SipHash-keyed duplicate-key visitors on the foundation-p05 list are unchanged by this version switch. Near misses
(0.97 to 0.99 mnemonic similarity) differ by an extra 20-byte key copy before `insert_full` (User-keyed maps read
through rmp_serde) or by an inlined vector drop; they stay open.

## Reproduction

```sh
bash research/work-items/RE-001-node115-foundation-fxhash-seqmap-visitors/build.sh OUT
python3 research/work-items/RE-001-node115-foundation-fxhash-seqmap-visitors/verify.py --rebuild OUT/objects --self-test
python3 -m unittest tests.test_foundation_fxhash_seqmap_visitors_115
```

`offline.log` holds two clean `--offline --locked` builds (identical object digests), both verifications, the negative
control with the rustc-hash 2.1.1 build, the rotate scan and `overlaps.py` (empty).
