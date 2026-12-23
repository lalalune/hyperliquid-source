# RE-004 #3908: TokenInfo and PerpMeta MessagePack readers of node 115

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

This packet compares 5 #115 functions (29,660 B) under assets and adds no registry credit: other packets hold
the one registry row of each window (fp-assets.json and assets-bytes-visit-seq-perpmeta.json). They are readers of the spot token
record TokenInfo and of the perp metadata record PerpMeta. Each is compared with a post-ThinLTO function of the
same length compiled from source in harness/ (rustc 1.95.0, release, ThinLTO, codegen-units 16, vendored serde
1.0.229 and rmp-serde 1.3.0). 27,820 B are raw-equal; the rest are relocation fields. census.py (adapted from
RE-002-node115-serde-family-b) checks every relocation by kind (call targets are function starts, GOT slots,
jump tables send each index to the same offset, constants and data are equal). Relocation values are not
linked by us; they are read from #115.

| Start | Bytes | Raw equal | Build | Function |
| --- | ---: | ---: | --- | --- |
| 0x1805380 | 3,317 | 3,069 | a | TokenInfo visitor visit_seq over serde SeqDeserializer |
| 0x2f89c10 | 3,317 | 3,069 | a | same, second code region |
| 0x18039c0 | 1,336 | 1,193 | b | PerpMeta visitor visit_seq over serde SeqDeserializer |
| 0x30e94a0 | 10,845 | 10,239 | b | rmp-serde Deserializer::any_inner for the PerpMeta visitor |
| 0x4be2cc0 | 10,845 | 10,250 | b | same, another code region |

The TokenInfo rmp any_inner copies 0x1a83670, 0x3176ce0 and 0x4b11390 (14,543 B each) are already registered
on main from source by RE-008-alt-token-info-decoders (node115-alt-decode19-*); this build also gives them
14,543 B, but they are not registered here.

## Observations
- The TokenInfo readers hold the text struct TokenInfo with 13 elements and the keys deployer, spec, spots,
  deploy_time, deploy_gas_wei, deploy_gas_token, evm_contract, full_name, seeded_usdc, non_circulating_users,
  deployer_trading_fee_share, frozen_users and annotation.
- In 0x1805380 a sequence that ends early raises invalid_length (0x17fbb40, 11 direct calls) with index 0
  and 2 to 11 (no direct call sets index 1), and never with 12. So fields 0 and 2 to 11 have no default;
  in the rebuild only annotation (12) has serde(default), and the bodies come out equal.
- Owner: research/work-items/RE-001-node115-function-owners/owners.tsv.gz gives component:assets (rule own-type,
  TokenInfo or PerpMeta) for all five.

## Reconstruction
- harness/ is a copy of the RE-002-node115-serde-family-b harness (features rmp and content) with two changes:
  - harness/l/src/trackers.rs: TokenInfo has serde(default) only on annotation. The family-b type also had it
    on evm_contract, full_name, seeded_usdc and frozen_users; with those defaults the same build gives 3,251 B
    for visit_seq and 14,338 B for any_inner (control in offline.log).
  - feature state_margin: the value type of PerpMeta.margin_table_id_to_margin_table becomes votes::MarginTable,
    the state form of a margin table (description, tiers keyed by lower bound in an L1Map, collateral token;
    serde(from = MarginTableSerde)). Without it (build a) PerpMeta gives 1,332 B visit_seq and 10,880 B
    any_inner against 1,336 and 10,845 in #115.
- build.sh therefore makes two builds: a (rmp,content) gives the TokenInfo readers, b (rmp,content,state_margin)
  gives the PerpMeta readers. In build b the TokenInfo visit_seq comes out 3,287 B (not 3,317), so each window
  is taken from the build named in the table; census.py searches both object directories.

## Not matched
- PerpMeta readers 0x2f88180 (1,485 B), 0x47dad40 (1,735 B) and 0x1c3a7f0 (10,745 B): no build here gives these
  lengths. Not registered.
- 0x47dc830 (3,494 B), the visit_seq called by the third any_inner copy 0x4b11390: this build's 3,317 B body
  differs in how deploy_gas_token is read (the node builds a deserializer on the stack with a vtable at
  0x649ae78 instead of calling the u8 visitor). Not registered.

## Reproduce
    bash research/work-items/RE-004-node115-token-info-decoders/build.sh OBJ    (two builds, about 7 min)
    python3 research/work-items/RE-004-node115-token-info-decoders/census.py --verify OBJ/a/x86_64-unknown-linux-gnu/release/deps,OBJ/b/x86_64-unknown-linux-gnu/release/deps
    python3 tools/run_tests.py --only tests/test_assets_token_info_decoders_115.py

build.sh gives only the bin crate -C linker=true (objects are compared before linking), so build scripts
still link on a host whose triple equals the target. offline.log holds the commands and outputs behind every
number above, including the control.
