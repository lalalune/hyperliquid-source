# RE-004 #3908: serde_json readers of spot and exchange state in node 115

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Question: which Rust definitions produce the large serde_json `deserialize_struct` bodies of the spot and exchange
state that no registered window covered? Each function below is a complete .eh_frame range compared with a
post-ThinLTO function of the same length compiled from the source in harness/ (rustc 1.95.0, release, ThinLTO,
overflow checks, vendored serde 1.0.229 and serde_json 1.0.154). census.py requires every byte outside the recorded
relocation fields to be equal and checks each field by kind: calls land on function starts, constants and strings are
equal, jump tables send each index to the same offset. Relocation values are read from #115, not linked by us, and
the names of called helpers are not proved.

<!-- table -->
2 windows, 19,479 bytes, 18,307 of them raw-equal.

| Start | Bytes | Raw equal | Owner | Function |
| --- | ---: | ---: | --- | --- |
| 0x1e4ae40 | 9,525 | 8,946 | assets | JSON reader of Aqav2TokenInfo |
| 0x405e090 | 9,954 | 9,361 | assets | JSON reader of Aqav2TokenInfo |
<!-- end -->

The node holds two images of these readers (0x1d..0x2d and 0x3b..0x46). Build `first` gives the first image, build
`second` the other one, in which two generic users of `drop_in_place::<std::io::Error>` keep the error drops apart.

## Observations and reconstruction

- harness/ is a copy of the [TokenInfo packet](../RE-004-node115-token-info-decoders/)'s harness (which extends
  [RE-002-node115-serde-family-b](../RE-002-node115-serde-family-b/)) with the changes listed here.
- `Aqav2TokenInfo` (struct Aqav2TokenInfo with 8 elements; tes, trs, tea, erc, ie, wo, ts, h). In 0x1e4ae40 and
  0x405e090 the results of the 20-byte readers for `tea` and `erc` are split into the same 7 + 1 + 8 + 4 byte pieces as
  those of the two `User` fields (0x1e4bb79..0x1e4bbd2). The earlier harness read these fields as a bare
  `FixedBytes<20>` and gave 9,280 bytes for 0x1e4ae40. alloy-primitives' `Address` is a wrapper around
  `FixedBytes<20>` whose reader maps the inner result; with that wrapper both readers come out equal.
- Feature `walked` (build `first` only) iterates nine map types by value. That keeps `btree::map::IntoIter::dying_next`
  out of line in the map drops, as the calls to 0x244c5a0 and 0x2450bb0 in 0x1e4ae40 require. Without it the reader is
  9,908 bytes. In the second image those drops are called out of line, so build `second` leaves the feature off.

## Limits

- Type and field names are the serde names in #115. The Rust paths are the
  harness's own.
- `walked` and `second` are devices of the build, not claims about how the node is written.
- Call destinations, linked placement and data addresses are not reproduced.

## Reproduce

    bash research/work-items/RE-004-node115-spot-json-readers/build.sh OBJ        (prints the object directories)
    python3 research/work-items/RE-004-node115-spot-json-readers/census.py --verify DIRS_PRINTED_BY_BUILD
    python3 tools/run_tests.py --only tests/test_assets_spot_json_readers_115.py

census.py --verify also flips one compared byte of every window and requires the comparison to fail. offline.log holds
the commands and their output.
