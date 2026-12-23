# RE-004 #3913: how do the JSON and MessagePack readers build a FeeTracker?

Fees, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs, end exclusive.

| Window | Bytes | Equal before placement | Fields | Body |
|---|---:|---:|---:|---|
| 0x40ebcb0..0x40f0554 | 18,596 | 17,657 | 247 | serde_json `deserialize_struct` over `StrRead`, visitor FeeTracker |
| 0x2f932a0..0x2f93f36 | 3,222 | 2,961 | 71 | derived FeeTracker `visit_seq`, byte string as a sequence |
| 0x2f98060..0x2f9880b | 1,963 | 1,821 | 38 | derived ActionDelayer `visit_seq`, same reader |
| 0x2ff4420..0x2ff4779 | 857 | 769 | 23 | derived MedianStreamTracker of prices `visit_seq`, same reader |
| 0x2ff4780..0x2ff4a63 | 739 | 653 | 23 | derived MedianStreamTracker of `f64` `visit_seq`, same reader |

All five are equal outside their relocation fields and have the same unwind program and call sites. Each field
is decoded from the target and bound to the object's own symbol, one address per symbol. No other function in
the node has one of these shapes, and both one-byte shifts fail.

## What the first one says about the type

`collected_builder_fees` is a newtype, not a bare map. #115 keeps the text `tuple struct CollectedBuilderFees`
(0x7b9dee, 33 B, written by the `Expected` formatter 0x3c4d4b0). With
`struct CollectedBuilderFees(L1Map<User, L1Map<Token, Wei>>)` the JSON body is equal. With the bare map it has the
same length but 673 bytes outside the fields differ, because two stack slots trade places. That is the control.

Three more points were needed. `FeeTrial.b`, `FeeTrial.n` and `UserFeeState.r` are defaulted rate maps, not
options. `total_fees_collected` is read as the signed USDC notional and `total_spot_fees_collected` as the
unsigned one; #115 calls 0x46a9530 and 0x46a8910 for them.

The byte-sequence readers never accept a structured field, so every element fails and the interest is in the
default and drop paths. Their control has no second by-value user of the maps. rustc then keeps `BTreeMap::drop`
out of line and no body has the target's length.

## Build

`strings.patch` and `bytes.patch` change two pinned harnesses that are already in the tree:
`RE-001-node115-vendored-p05-json-access` and `RE-002-node115-serde-family-b`. `build.sh` copies them to work/,
applies the patches and builds each twice plus the control: rustc 1.95.0, serde 1.0.229, serde_json 1.0.152,
rmp-serde 1.3.0, ThinLTO, 16 codegen units, overflow checks, and `z_vendor` path remaps for serde_core, serde_json
and hashbrown. The two builds give identical bodies and records. With serde_json 1.0.154 the instructions of
0x40ebcb0 are the same, but the panic location at 0x647dd08 says read.rs 597:9 instead of 570:9.

## Limits

- A call field is bound by symbol. These direct callees have another body in the harness and get no credit:
  - 0x40ebcb0: 0x3904b80, 0x39094e0, 0x39350b0, 0x393c690, 0x3c75080, 0x3c7b8e0, 0x3c90840, 0x3ef1a90,
    0x452d8d0, 0x458fc90, 0x46a8910, 0x46a9530.
  - 0x2f932a0: 0x458fc90, 0x393c690, 0x39094e0. 0x2f98060: 0x3905690, 0x393dc20, 0x458dcb0, 0x3905a40.
    0x2ff4420 and 0x2ff4780: 0x3904b80.
- One text reached only from a callee of 0x40ebcb0 differs (0x43e1d1). Every data field of the five bodies is equal.
- The third FeeTracker JSON reader, 0x1ed4320 (17,357 B), is not matched. It drops the referrer maps out of line
  and the builder-fee map inline; the closest build gives 17,405 B.
- Codegen units and the extra map users are reproducing conditions, not claims about the node's sources. Rust
  source text and the meaning of the shortened keys stay unknown. No gate changes.

## Reproduce

Linux x86-64, Python 3.12, pyelftools, capstone, binutils. From the repository root:

```sh
p=research/work-items/RE-004-fees-tracker-readers
bash $p/build.sh                                   # about 20 minutes, work/fees-tracker-readers
python3 -B $p/census.py | diff $p/offline.log -
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

`census.py --write`, `register.py` and `make catalogue` regenerate the packet and its rows. `place.py` is the
comparison: it never edits object bytes to fit.
