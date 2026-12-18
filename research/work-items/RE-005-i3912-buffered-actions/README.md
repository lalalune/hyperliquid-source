# RE-005 #3912 · Twelve buffered action and variant readers

Action-wire, vendored-crates dependency. Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 99ca2fd252. Can the two child-vault set readers reproduce the
tree cleanup edges of #115? Which other buffered readers agree in this build?

## Evidence

ELF virtual addresses, exclusive ends. The caller column gives a direct E8
site. Baseline is the byte length of the unmodified Cargo build. Fixed is
the number of bytes outside actual object relocation fields, all equal.

| Payload and error type | Extent | FDE | Caller | Baseline | Raw | Fixed |
| --- | --- | --- | --- | ---: | ---: | ---: |
| NetChildVaultPositionsAction RMP | 0x39fa4c0..0x39fba6b | 0x12313e4 | 0x36b7fc1 | 4869 | 5171/5547 | 5139 |
| NetChildVaultPositionsAction JSON | 0x3a3e650..0x3a3f8e0 | 0x12326d4 | 0x36c11ac | 4315 | 4404/4752 | 4368 |
| OutcomeDeployAction JSON | 0x39f6d70..0x39f7ad0 | 0x12312e8 | 0x36c1d21 | 3527 | 3171/3424 | 3136 |
| SubAccountSpotTransferAction JSON | 0x39d4d90..0x39d5fc7 | 0x1230868 | 0x36c05b9 | 4791 | 4269/4663 | 4219 |
| ApproveBuilderFeeAction JSON | 0x3a33170..0x3a346c1 | 0x12323e0 | 0x36c1947 | 5451 | 5015/5457 | 4965 |
| UsdClassTransferAction JSON | 0x39bc110..0x39bd508 | 0x1230184 | 0x36c1c1c | 5087 | 4661/5112 | 4612 |
| variant ValidatorL1VoteAction::ModifyAqav2 RMP | 0x3ad4580..0x3ad5be5 | 0x1237d44 | 0x4693f1c | 5733 | 5264/5733 | 5225 |
| variant ValidatorL1VoteAction::ModifyAqav2 JSON | 0x3b0fdf0..0x3b10f03 | 0x123919c | 0x46945b2 | 4371 | 3992/4371 | 3951 |
| variant Hip3DeployAction::Star JSON | 0x3afa1f0..0x3afb0a2 | 0x1238a10 | 0x366533e | 3771 | 3488/3762 | 3454 |
| variant Hip3DeployAction::InsertMarginTable JSON | 0x3ae7b80..0x3ae8973 | 0x1238380 | 0x36650fa | 3451 | 3302/3571 | 3271 |
| variant Hip3DeployAction::SetFeeRecipient JSON | 0x3b26140..0x3b26d95 | 0x12399d0 | 0x3665379 | 3163 | 2900/3157 | 2869 |
| variant Hip3DeployAction::SetSubDeployers JSON | 0x3b041c0..0x3b04daa | 0x1238dac | 0x36650bf | 3322 | 2788/3050 | 2758 |

The 17 incoming edges include a second MessagePack call at 0x36be82c
and four calls from 0x36b8c90. Replay checks the operand, opcode and
caller packet's relocation symbol. The four Hip3 sites come from the
visitor at 0x3664f90. The two ModifyAqav2 sites come from separate vote
visitors at 0x4693ce0 and 0x46943a0. Only the twelve callees are counted.

Each child-vault body names childVaultAddresses and assets. Each has
two unknown-field edges, three invalid-length edges, missing and duplicate
field messages, and two calls to each of two deserialize_newtype_struct
helpers. The helper pairs are 0x3a9d450 and 0x3aa08f0 for MessagePack,
0x3a9ed00 and 0x3aa3b10 for JSON. All eight sites have matching helper
bodies outside relocations. Both readers also reach the 181-byte pair
cleanup at 0x3b64f40 twice. The concrete payload reproduces that cleanup
previously modeled in RE-001-tree-cleanup-3937f60 with two maps.
The comparisons support two wrapped ordered sets. Type spelling and
validation after decoding remain open.

## Implementation and comparison

build.sh compiles the locked RE-010-alt-action-deserializers harness and
uses a work copy of src/node115-alt-trading-action-deserialize. The probe
uses UnvalidatedSet for both fields, retains the address set iterator's
next and asset set drop functions, and uses a ThinLTO import instruction
limit of 200. This limit is a comparison setting. Original build flags
remain unknown. No shared implementation change. The checker adapts the
RE-005-i3912-create-vault-content comparison and uses the same ELF readers.

Ten baseline extents differ. Both ModifyAqav2 bodies already match in
the baseline. A scan of equal-size FDEs finds three additional matches
for those two bodies outside relocations. The first invalid_length
destinations distinguish 0x2159540, 0x3ad4580 and 0x57978c0
(0x17fbb40, 0x2f7fe90 and 0x47d2d20), and 0x214fe50 and 0x3b0fdf0
(0x2cf1300 and 0x45a8f80). The other three copies have separate packets
and receive no additional credit. Each of the twelve selected records
uses a distinct compiled body. No padding or target bytes enter bodies.bin.

Two independent builds give the same bodies and comparison records.
Of 52,599 bytes, 48,425 agree raw and 47,967/47,967 agree outside 449
PC32, 493 PLT32 and 216 GOTPCREL four-byte fields. All twelve FDEs
are relocation-qualified only. comparison.json stores offsets, addends,
referents, hashes, differences, helper measures and unwind records.
CIE, CFI and 2,644 LSDA bytes agree under the shared unwind comparator.
Replay checks 184 byte references, 55 string-slice references, 252
entries across 27 dispatch tables, and 83 Expected vtable references
including slot +24 code outside method relocations. Adjacent dispatch
tables are split at the 15-way content selector and the field count.
Short bodies, reversed tables and changed fixed instructions fail.
A relocation-only mutation survives the masked comparison.

Of 21 source locations, 17 match after the serde path remap. Four
references to 0x6483b40 identify primitive-types/src/lib.rs line 97
column 2 versus the reconstructed bytes.rs line 126 column 22. The
checker validates and prints both builds' variable path records, then
keeps only their common relative source, line and column in comparison.json.
This difference remains open and changes no compared instruction.

## Remaining gaps

Of 788 symbol sites, 629 match outside the helper's own relocations.
The 114 unmeasured sites refer to sdallocx, memcpy and unwind resume.
At 20 tree edges the helper sizes agree but the instructions differ
at 766 offsets in 0x39094e0 and 14 in 0x3930d60. The representative
tree build cited above has separate matching bodies. The other 25
sites have extent differences at 0x3a9d990, 0x3a9c8b0, 0x39ea8a0,
0x3b62c50 and 0x3b63e90. No helper is registered here.

## Wrapper controls and reproduction

Using User(Address) for subAccountUser and builder retains both JSON
parent matches and changes the four calls to 0x3a9d990 from a 323-byte
candidate to a matching 237-byte helper. Further replacing the transfer
amount's UnvalidatedString with Amount grows the parent from 4,663 to
4,787 bytes. The User control still gives 400 vs 344 at 0x3a9c8b0.
These are additional probes only. The registered objects preserve the
original address and amount declarations and the failures above.

Run at the repository root on Linux x86-64 using rustc and Cargo 1.95.0,
Python 3.12.3 and pyelftools 0.33. Use fresh directories. The two
control probes reuse the same locked dependency build recipe.
No captured executable or harness runs. offline.log records the build
inputs, replay, path differences, control hashes and results.

```sh
p=research/work-items/RE-005-i3912-buffered-actions
bash "$p/build.sh" work/proof70 work/proofdep70
bash "$p/build.sh" work/repeat70 work/repeatdep70
python3 -B "$p/check.py" --build work/proof70 work/proofdep70
python3 -B "$p/check.py" --build work/repeat70 work/repeatdep70
bash "$p/build.sh" work/user70 work/proofdep70 user
bash "$p/build.sh" work/amount70 work/proofdep70 amount
python3 -B "$p/wrappers.py" work/user70 work/amount70
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

To regenerate, add --write to the first comparison and use --register
on replay followed by make catalogue. The work leaves transitive helper
identity, linked data and final placement open. No acceptance gate change.
Next isolate the 344-byte string reader at 0x3a9c8b0 and the 2,753-byte
Hip3DeployAction drop at 0x3b62c50.
