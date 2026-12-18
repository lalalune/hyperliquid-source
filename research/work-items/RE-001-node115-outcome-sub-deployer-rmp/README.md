# RE-001 #3929 · Outcome sub-deployer permission rows

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference bdff2bb196. Static only. Two previously unattributed complete
FDEs in RE-001-node115-fde-residual-ledger-s3. Component action-wire.
No gate change.

## Observations

Addresses are ELF VAs, ends exclusive. The sequence paths at 0x419d8a0
and 0x419cd20 each contain four direct calls to these two writers.

| Target | Bytes | Calls from 0x419d8a0 | Calls from 0x419cd20 |
|---|---:|---|---|
| 0x469d780..0x469d9c2 | 578 | 0x419d98f, 0x419d9c9, 0x419dacd | none |
| 0x469d9d0..0x469dce3 | 787 | 0x419dafb | 0x419ce0f, 0x419ce49, 0x419cf4d, 0x419cf7b |

The first reader of the input row in each writer takes the variant at
+1, then the address at +2, then the bool at +0. The borrowed path
checks the serializer byte at +0xb and passes 3 to write_map_len or
write_array_len. Its named keys are variant (0x7db359), user (0x459fa4)
and allowed (0x7db360). The owned path reads +0x1b, produces 0x83 or
0x93, and stores the keys inline. Both pass length 20, output capacity
42 and a cleared trim flag to GOT 0x64e4d08, RELATIVE to 0x2eabb50.
The last field combines the input byte with 0xc2 before 0x3d52310.

The calls at 0x469d81f and 0x469da6c lead to 0x3c0b9e0 and 0x3c0bab0.
The two five-way switches at 0x7b375c and 0x7b3770 give the same
permission order. The borrowed writer references these strings directly.

| Index | VA | Name |
|---:|---|---|
| 0 | 0x7bab00 | registerAndAssociateNamedOutcomeFromTemplate |
| 1 | 0x7bab2c | registerQuestionFromTemplate |
| 2 | 0x7bab48 | registerStandaloneOutcomeFromTemplate |
| 3 | 0x7bab6d | settleOutcome |
| 4 | 0x7bab7a | settleQuestion |

## Inference

This identifies the SetSubDeployerInput row of the outcome deployment
action. The combination of all five permission names, the field order
and the 22-byte layout agrees with
src/node115-alt-trading-action-serialize/src/outcome.rs and
RE-001-i3912-outcome-deploy-clone. Allocation follows the application
row's Serialize implementation. The enum helpers already have separate
dex-registry comparisons. The model uses an address wrapper for the
20 bytes. Serialization cannot distinguish its original type name.
The observed try_reserve failure arm in the first writer is consistent
with a borrowed buffer like rmp-serde's FallibleWriter. A plain borrowed
Vec in the same probe produced 851 bytes and omitted that path.

## Comparison and limitations

Two clean builds agree. Two relocation-qualified windows, zero raw-equal.
The first gives 522/578 raw bytes and 522/522 stable bytes. The second
gives 739/787 and 739/739. Combined 1261/1365 raw, 1261/1261 stable.
The only masks are 26 four-byte ELF PC32, GOTPCREL and PLT32 fields,
all with addend -4. The bodies file holds unmodified compiler output.
census.json records raw target bytes, differences, bindings, source
hashes and matching CIE/CFA data. No LSDA. Flipping a bit in each stable
byte independently fails the comparison. For each operand the same
mutation survives masking but fails destination validation. A shortened
frame fails the range check.

The same build reproduces both variant helpers outside their relocations,
including all ten table entries and the interior string reference at
0x7bab38. The enum helper's PC32 at +370 has addend 8. Marker is 78/78
raw, reserve 130/130 stable. No additional windows for these helpers.
Map and array lengths each measure 735 vs 713 bytes, borrowed write_str
1307 vs 1270 and finish_grow 382 vs 233. Owned write_str has equal size
532 with mismatches outside relocations at +283, +287 and +288.
The GOT callee is checked by destination only. Deeper helper references,
allocator behavior, final placement and whole-program identity remain
open. Next isolate the three owned write_str differences.

## Reproduce

From the repository root, Linux x86-64, rustc 1.95.0, Python 3.12.3,
Capstone 5.0.7. Locked offline serde 1.0.229, rmp-serde 1.3.0, rmp
0.8.15 and impl-serde 0.4.0. ThinLTO, opt-level 3, overflow checks,
16 codegen units and -Csave-temps. Only the independent Rust test runs.
It checks layout, all ten permission/boolean combinations, array and
map encodings, a leading zero and high address bytes, and six capacities.

```sh
p=research/work-items/RE-001-node115-outcome-sub-deployer-rmp
d=$(mktemp -d work/permission.XXXXXX)
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$p/probe/Cargo.toml" --target-dir "$d/test"
python3 "$p/census.py" "$d" --build
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
```

Initial capture adds --write to census.py. Registration uses
register.py --register followed by make catalogue.
