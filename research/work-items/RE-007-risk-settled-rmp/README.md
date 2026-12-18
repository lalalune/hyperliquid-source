# RE-007 #3916 · Which records do the two outcome pair writers serialize?

Risk, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b0289aa420. Static ELF analysis and offline Rust builds. No gate change.

## Evidence

The 1976-byte FDEs at 0x415b170 and 0x413f570 call two versions each
of the same record writers. Each cell below uses ELF VAs and exclusive
ends. The caller column lists the direct call instruction. The nested
calls at 0x3c02fd8 and 0x3c032f6 independently establish the pairing.

| Caller | Complete FDE | Record and writer | Raw equal | Equal outside RELA |
|---|---|---|---:|---:|
| 0x415b597 | 0x3c02f50..0x3c0324f | o/f/d buffered |735/767|723/723|
| 0x415b40e | 0x3c03250..0x3c033e4 | o/f/d direct |369/404|360/360|
| 0x413f997 | 0x3c04aa0..0x3c04e4e | s/n/d/D/f buffered |881/942|866/866|
| 0x413f80e | 0x3c04e50..0x3c050a3 | s/n/d/D/f direct |528/595|515/515|

The SideMap calls at 0x3c04b3a and 0x3c04f02 select two additional
rmp-serde dependency instances. Both serialize two consecutive 32-byte
values with the same TaggedName callee per writer. Their array headers
and error literal at 0x7b97a3 match the target. An additional [u8; 20]
caller keeps the tuple end functions out of line. Without it the direct
and buffered helpers measure 304 and 310 bytes respectively.

| Caller | Complete FDE | Dependency | Raw equal | Equal outside RELA |
|---|---|---|---:|---:|
| 0x3c04b3a | 0x419c310..0x419c48e | SideMap buffered |360/382|358/358|
| 0x3c04f02 | 0x41a2f00..0x41a3070 | SideMap direct |345/368|344/344|

The direct writers inspect the named-fields flag at +11, select map or
array headers of length three or five, and conditionally emit keys.
The outer record passes +0 to the corresponding inner serializer, loads
binary64 at +168, then reads the text pointer and length at +152 and +160.
The inner record uses SideMap at +0, two strings at +64 and +88, an
optional OutcomeDeployer at +120, and binary64 at +112. The buffered
outer writer inlines the binary64 encoding. The inner one calls 0x4199380.
The direct writers both call 0x4199450. These observations support the
same models as RE-007-node115-part-risk-47-proof and RE-007-node115-risk-question-json.
The Rust names and business meaning of both f fields remain inferences.

The optional D value has a more specific encoding than a raw byte array.
At 0x41a3e10 and 0x41a2540 the ordinary branch clears a 42-byte buffer,
takes 20 bytes of input, disables trimming, calls through GOT 0x64e4d08
to 0x2eabb50, then calls 0x41c6110 or 0x41c6610. The formatter writes
the 0x prefix and uses the lowercase table at 0x455d40. See also
RE-002-node115-rust-impl-serde-hex-bindings. Both rebuilt branches agree
through the return at +148 outside those two calls. The special _ExtStruct
path in the build also calls the formatter, giving 219 bytes versus 177
in the target. OutcomeDeployer is 15 bytes long and cannot select the
ten-byte special name. Neither helper is counted.

## Implementation and limits

src/node115-risk-settled-rmp reuses the MIT record layouts and build
inputs of node115-risk-question-entry and node115-risk-question-rmp, adding
impl-serde 0.4.0 for lower-case hex. The auxiliary BTreeMap callers induce
both writer types. An initial array-payload trial produced 398/590 bytes
for the direct records with write_f64 called directly. Forcing that helper
inline kept serialize_f64 separate and reproduced the 486-byte callee.
The array model still produced 484-byte deployer helpers. Using hex without
the newtype inline control gave 583/930-byte inner writers. prepare.py
sets only two inline attributes in temporary vendor copies. They model
observed call boundaries. Original global compiler settings remain unknown.

Two clean builds give four distinct first-party STT_FUNCs, 2513/2708 raw-equal bytes,
2464/2464 equal outside the 61 four-byte PC32 and PLT32 fields, zero
fully raw-equal functions. The two SideMap dependencies have 705/750 raw and 702/702 outside
12 fields of the same kinds. Both compiled hashes and both target hashes
equal the existing RE-002-node115-trading-state-encoders entries at
0x419c310 and 0x41a2f00. We verify those entries without registering
them again. The new evidence ties their generic bodies to specific calls.
The buffered writers at 0x3c02f50 and 0x3c04aa0 also have identical
source and target hashes to RE-007-node115-risk-outcome-rmp (17fd7d8a4d).
We check those entries and add only the two direct records, 897/999 raw
and 875/875 equal outside RELA. Their bodies differ in length from the
398- and 590-byte instances in that packet.
All six compiled bodies have different hashes. records.json lists symbols, offsets, addends
(-4), destinations and hashes. bodies.bin is compiled output. check.py
checks each literal and call binding, compares relative readelf CFI rows,
rejects a one-bit edit at each byte including masked fields and rejects
each one-byte shift. Thirteen additional helpers match outside their own
RELA fields, with those destinations unchecked. The buffered tuple end at
0x41d4150 measures 346/324 bytes built/target. No further helper or caller
registration. Complete unwind metadata, linked placements, shared data,
vtables, nested calls and whole-component identity remain open. Next
isolate the buffered tuple end mismatch. No captured code ran.

## Reproduce

From the repository root with fresh work directories and locked dependencies
cached. Test the ordinary vendor sources separately. Add --write to the first
check to regenerate the object evidence. offline.log retains target hex,
build commands, tool versions and negative controls. The Rust tests cover
field offsets, signed zero, positional versus named output, absent and
present deployers and preservation of leading zeroes.

```sh
p=research/work-items/RE-007-risk-settled-rmp
s=src/node115-risk-settled-rmp
python3 "$p/prepare.py"
for i in a b; do
  cargo +1.95.0 rustc --manifest-path "$s/Cargo.toml" --target-dir work/sr8c-$i --release --offline --locked -j5 \
    --config 'patch.crates-io.rmp.path="work/sr8-vendor/rmp-0.8.14"' \
    --config 'patch.crates-io.rmp-serde.path="work/sr8-vendor/rmp-serde-1.3.0"' --bin risk_settled_rmp -- -C save-temps
  python3 "$p/check.py" work/sr8c-$i
done
cargo +1.95.0 test --manifest-path "$s/Cargo.toml" --offline --locked --release -j5 --target-dir work/sr8c-a
python3 "$p/register.py"
make catalogue
make verify catalogue-check
```
