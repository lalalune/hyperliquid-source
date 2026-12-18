# RE-010 #3925 Borrowed Vault serializers

Vaults, static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ee71bc5d8f plus the RE-010-i3925-vaults-records, vec-placement and
borrowed-f64 packets. Can one derived Rust Vault with real rmp-serde
dependencies reproduce all three borrowed writers, including the
828-byte version previously reached via a separate field model?

## Observations

All addresses are ELF VAs. Each start has one complete .text FDE, no LSDA
and a single masked body hit. Each inbound site is a direct call from
the corresponding collector (0x2216070, 0x4180260, 0x52d78b0). The JSON
writers and borrowed state records supply external witnesses.

| Site | Start | Size | JSON | Record | Raw before | Outside slots |
|---|---|---:|---|---|---:|---:|
| 0x22163f2 | 0x28b9e30 | 808 | 0x28ba160 | 0x28baef0 | 701 | 692 |
| 0x41805e2 | 0x44a66f0 | 816 | 0x44a6320 | 0x44a7470 | 712 | 704 |
| 0x52d7c6a | 0x4d7ee30 | 828 | 0x4d7ea60 | 0x4d7f3b0 | 734 | 712 |

The first passes Time to 0x226f130. The other two call collect_str.
Only the last loads the leader_commission address in the parent, before
calling 0x4e0ee30. All use a distinct key-specialized lockup_duration
field writer. The lockup_duration and s literals in these callees refine
the Wave 1 max_distributable and b7 placeholders. See the borrowed-fields
and borrowed-f64 packets for key and value evidence.

## Reconstruction and placement

Use the same MIT Vault harness in three code generation contexts. The
bn variant outlines time. The outline41 variant outlines serialize_f64.
For the third use bni with rates.patch, a second derived struct with 15
f64 fields. Without this use bni gives the 816-byte body and a 126-byte
commission writer. With it rustc keeps the key argument and emits 828
and 120 bytes respectively. This is a compiler experiment. Neither the
extra type nor these exact build options are claimed as original source.

Predict map and array writers from the first two state record calls,
then string and time writers by distinct extents. Match compiled field
bodies across .text and select the nearest candidate calling the same
string writer. For H160 that rule failed at parent offsets 390 and 455
in the middle region (0x422f880 instead of 0x4200500). Use the unique
656-byte writer referencing builder with the same map, array and string
calls in each region. Its sole 114-byte callee is also a masked H160
hit. The calls 0x240b795, 0x44c88b5 and 0x5929925 select 0x24a57d0,
0x4200500 and 0x537f700. JSON RIP references select the key addresses,
and the state record supplies Time. These rules were inferred after
inspection. They reproduce unchanged after zeroing all 86 parent slots.

records.json holds bounds, sources, exact slots, candidate sets, hashes,
residuals, unwind bytes and controls. Before placement mask only the
26 PC32 literal and 60 PLT32 call operands. Apply S + A - P with A = -4.
bodies.bin then matches 2,452/2,452 raw bytes with no masks. All 2,108
single-bit flips outside operands, 86 mask shifts by eight, 86 one-byte
destination shifts and three truncations fail. Each linked 24-byte CIE
matches and its 76-byte FDE matches after rebasing only the CIE pointer
and initial PC. Replace three existing candidates retaining their prior
records. Count no extra intervals or shared helpers.

## Reproduce

Linux x86-64, Rust 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. From the root run the bn and bni
build loop in ../RE-010-i3925-vaults-records/README.md and the two
outline builds in ../RE-010-i3925-vaults-borrowed-f64/README.md.
Keep the same source path across both builds per variant. Then run

```sh
d=research/work-items/RE-010-i3925-vaults-borrowed-parents
mkdir -p work/multi9
cp -r work/bni1/harness work/multi9/
(cd work/multi9/harness && git apply "../../../$d/rates.patch")
for out in multi9 multi9b; do
  CARGO_TARGET_DIR=$PWD/work/$out/out RUSTFLAGS="-C save-temps" cargo +1.95.0 build --offline -j4 --locked --release --target x86_64-unknown-linux-gnu --manifest-path work/multi9/harness/Cargo.toml
done
python3 "$d/check.py" work/{bn1,bn2,outline41,outline43,multi9,multi9b}/out > work/parents.log
cmp "$d/offline.log" work/parents.log
python3 "$d/check_helpers.py" > work/helpers.log
cmp "$d/helpers.log" work/helpers.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Each pair must agree exactly. Against saved JSON only, ignore path-sensitive
symbol hashes and unplaced source frame coordinates. All placed frames
and code remain mandatory. Use --write for records and bytes, --register
for vaults shard replacement and make catalogue to regenerate.

## Remaining gaps

See offline.log for all 33 direct helper comparisons. Ten remain different
in this build. Seven differ in extent in the first two regions. In the
third region write_str differs in extent and the two 735-byte length
writers each differ at three unmasked bytes. check_helpers.py compares
all nine rmp helpers to independent placed Rust in RE-002-node115-rmp-encode-link.
All nine are raw equal there. The independent 172-byte Time candidate
in RE-007-node115-dex-registry-identity-batch-5 matches 160/160 outside
three slots at +66, +114 and +135. Next resolve those two collect_str
calls and the data operand independently. Transitive data and calls, whole ELF
unwind, vtable closure and the ownership denominator remain open. Static
only, no captured executable run or gate change.

## Catalogue blocker during registration

At 19662ac30a make catalogue rejected the risk-tier-by-leverage records.json
digest. The same mismatch exists on 77930118e6 before the vaults commits.
The index pinned c6af461c… (records-before-integration.json). The packet
manifest authenticates 19822783… (records.json). Only the Rust symbol
suffix differs. From root run

```sh
p=research/work-items/RE-007-i3916-risk-tier-by-leverage
sha256sum -c "$p/MANIFEST.sha256"
python3 "$p/verify.py"
diff -u "$p/records-before-integration.json" "$p/records.json"
```

The manifest and two-build comparison passed, including 879/879 bytes
outside the four operands. The diff reports only the symbol change.
The existing vaults_registry_i3925.replace_windows with empty windows
and the manifest's records.json digest refreshes that one shared index
pin. No risk shard, comparison, evidence or gate changes are needed.
