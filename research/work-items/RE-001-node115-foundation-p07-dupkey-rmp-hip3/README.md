# RE-001 node #115: rmp SeqMap<usize, Hip3DeployerFeeState> duplicate-key visitors (foundation-p07, #3906)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only; nothing from the node is executed.

## Result

Two complete `.eh_frame` functions of #115 (2,283 bytes, 2,062 raw-equal before relocation) equal post-ThinLTO bodies of
`Pairs::visit_seq` of the duplicate-rejecting map `SeqMap<usize, Hip3DeployerFeeState>` read through `rmp_serde`:

| Start | Bytes | Reader |
|---|---:|---|
| 0x47068c0 | 1,152 | pair sequence: each element read by rmp `any_inner::<TupleVisitor<usize, Hip3DeployerFeeState>>` 0x3072530 |
| 0x4710e90 | 1,131 | MessagePack bin read as a byte sequence (`SeqDeserializer<Copied<Iter<u8>>>`, element via `visit_u8` 0x3803fa0) |

Every byte outside the recorded relocation fields is equal (TLS `GOTTPOFF` fields of `RandomState::new()` compared with
the psABI IE-to-LE relaxation). Two independent builds give the same objects (offline.log). Both windows were unregistered
on main when the census ran.

## Evidence for the types

* Observation: both visitors are called only from rmp `any_inner` 0x3399710, which is called from the dex-registry
  MessagePack reader 0x33900c0 (`MainOrHip3` state). 0x47068c0 calls 0x3072530, registered by
  RE-007-node115-dex-registry-identity-batch-9 as `any_inner::<TupleVisitor<usize, dex::Hip3DeployerFeeState>>`; both
  drop the map through the same 0x46e9340.
* Model: `Hip3DeployerFeeState { df: Hip3DeployerFee { fs: f64, gm: GrowthMode }, lct: Option<Time> }`, copied from
  that packet's `dex.rs`.
* Build: this harness is the one of RE-001-node115-foundation-p07-dupkey-rmp-nonceset plus, in `harness/l/src/trackers.rs`,
  those types and a reader struct `ExtraMapsR` with three rmp SeqMap fields (`SeqMap<User, AbstractionCounters>`,
  `SeqMap<usize, Hip3DeployerFeeState>`, `SeqMap<Question, QuestionSpec>`), and in `lookups.rs` never-inlined lookups for
  the first two maps (so `IndexMap::hash` keeps out-of-line callers, as in RE-001-node115-foundation-p07-dupkey-json).
  `ExtraMapsR` is a build device, not a claim that #115 has such a struct.

## Not closed

* The added struct moves code between codegen units: this build no longer gives the 0x46fc760 body of the nonceset
  packet (near.py 0.977 in offline.log). The two packets stay separate, each with its own harness.
* `SeqMap<User, AbstractionCounters>` (0x4707bf0, 0x47027b0) and `SeqMap<Question, QuestionSpec>` (0x470f750, 0x4701c90):
  close but not equal (offline.log); the value layouts probably differ.

## Reproduce

```
bash research/work-items/RE-001-node115-foundation-p07-dupkey-rmp-hip3/build.sh $TMPDIR/hp
python3 research/work-items/RE-001-node115-foundation-p07-dupkey-rmp-hip3/verify.py --rebuild $TMPDIR/hp/objects --self-test
```
