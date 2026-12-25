# RE-002 #11389: Hip3 map payload entry writers (rmp-serde 1.3.0)

Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node was only read, never executed.

## Result

Four complete .text FDEs, 2,556 bytes, equal to a rustc 1.95.0 build outside their relocation fields
(2,470 bytes raw-equal; the remaining 86 bytes are relocation fields).

| #115 FDE | Bytes | Body | Writer |
| --- | ---: | --- | --- |
| 0x41b2d80 | 636 | serialize_entry::<str, L1Map<Coin, Hip3DeployerFee>> | Serializer<Vec<u8>> |
| 0x41b3b50 | 636 | same compiled body, differing-callee copy | BufWriter serializer |
| 0x41b37b0 | 642 | serialize_entry::<str, L1Map<Coin, Option<u64>>> | Serializer<Vec<u8>> |
| 0x41b7600 | 642 | same compiled body, differing-callee copy | BufWriter serializer |

The function is serde_core::ser::SerializeMap::serialize_entry for the rmp-serde MaybeUnknownLengthCompound,
with L1Map::serialize (collect_seq over the deque or tree iterator) inlined. It is generic library code over
first-party payload types: windows carry component action-wire and dependency vendored-crates, like the other
RE-010 action serializer generics.

0x41b3b50 and 0x41b7600 are not compiled from their own instance: the harness only serializes into Vec<u8>. Their
non-relocation bytes equal the Vec body, but their call fields reach the BufWriter write_str (0x41c6110) and other
collect_seq copies, so they are registered with dcopy ids and say so in their labels.

## Observations

- Callers: TaggedSerializer::serialize_newtype_variant at 0x4725340 (calls 0x41b2d80) and 0x4727c30 (calls
  0x41b37b0); their callers 0x36a9f70 / 0x36a9cb7 pass the 16-byte name Hip3DeployAction and variant indexes 13
  and 7, which are SetDeployerFees and SetOpenInterestCaps in src/node115-alt-trading-action-serialize.
  0x4720590 / 0x472cde0 call the BufWriter copies.
- The value at r8 is an L1Map: word 0 equal to 2^63 selects the tree (root, height, length at +8/+0x10/+0x18),
  otherwise a VecDeque (cap, ptr, head, len). Element strides are 0x38 and 0x28.
- Element writers: 0x41b9e40 (a (T0, T1) Serialize whose second element calls the registered
  Hip3DeployerFee serializer 0x36a6d30) and 0x41bab50 (registered as (&Text, &Option<u64>) by another packet).

## Inference

In #115 the payloads of SetDeployerFees and SetOpenInterestCaps are UnvalidatedMap<Coin, _>, not the
UnvalidatedVec<(Coin, _)> the crate had. The crate now has a feature hip3-maps that selects the map form; its
default is unchanged so RE-010 rebuilds are not affected. Option<u64> for the caps value is taken from the
0x41bab50 element type and the 0x28 stride; the entry writer itself only depends on the layout.

## Unknowns

- The element writers and the collect_seq bodies (0x4165fa0, 0x414ec70) are not compiled from this harness; the
  harness bodies for them differ (683 / 1001 bytes against 831). In #115 both collect_seq call sites of one entry
  writer reach one address, while the harness has two instances of the same generic (outer config
  StructMapConfig<DefaultConfig> and the buffer DefaultConfig); census.py prints these and does not refuse them.
- Why codegen-units = 2 (and the RE-010 separate-unit 3-unit build) reproduce the block order while 6 to 24 units
  give 620 / 626 bytes; offline.log keeps the sweep.

## Reproduce

From the repository root, with rustc 1.95.0 x86_64-unknown-linux-gnu and the vendored crates (offline):

    sh research/work-items/RE-002-i11389-hip3-l1map-entries/build.sh "$TMPDIR/hb1"
    sh research/work-items/RE-002-i11389-hip3-l1map-entries/build.sh "$TMPDIR/hb2"
    python3 research/work-items/RE-002-i11389-hip3-l1map-entries/census.py --generate "$TMPDIR/hb1/x86_64-unknown-linux-gnu/release/deps" "$TMPDIR/hb2/x86_64-unknown-linux-gnu/release/deps"
    python3 research/work-items/RE-002-i11389-hip3-l1map-entries/census.py --rebuild "$TMPDIR/hb2/x86_64-unknown-linux-gnu/release/deps"
    python3 research/work-items/RE-002-i11389-hip3-l1map-entries/census.py

Without a build, the last command checks bodies.bin, records.json and the shard against #115.
offline.log holds the commands and outputs, including the negative sweep.
