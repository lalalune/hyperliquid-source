# RE-010 #3925 Vault user-state JSON pretty writers

Vaults. Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis based on 19662ac30a and RE-010-i3925-vaults-borrowed-parents.
Does replacing the batch 8 two-integer stand-in with the MessagePack
field layout explain the callers of FollowerOwnership?

## Observations and interpretation

For the three user-state writers, each 1,886-byte collector calls the indicated .text FDE at +1005.
The last two share one unplaced object. The record column gives the
MessagePack key witness. The Vault and number columns are adjacent
serializer families used to predict the JSON calls.

|Complete FDE [start,end)|Collector|Record|Vault|Number witness|Ownership|
|---|---|---|---|---|---|
|0x28ba7f0..0x28baaae|0x255a640|0x28baef0|0x28ba160|0x274cf60|0x28ba5b0|
|0x44a7170..0x44a7463|0x4610af0|0x44a7470|0x44a6320|0x3beac00|0x44a6f30|
|0x4d7f660..0x4d7f953|0x5061db0|0x4d7f3b0|0x4d7ea60|0x4d6fee0|0x4d7f170|

The first JSON writer calls ownership at +167, a 252-byte entry
serializer at +207 and a 316-byte collect_str twice at +338 and +458.
The 755-byte siblings instead separate the n key and the 474-byte
number write. The derived UserState uses o for the ownership pair, n
for a signed qword and v/l for two Time values. This is a layout and
writer inference. The borrowed display wrapper leaves the timestamp
format and financial interpretation open.

## Placement and controls

Each record has four distinct RIP-relative references to single-byte
keys o/n/v/l. Only the first and last groups have consecutive addresses.
Each 976-byte JSON Vault supplies the 520-byte key, 316/323-byte time,
330-byte end and 142-byte reserve callees and its error path operands.
The number witness calls the same key routine and supplies the unique
252-byte entry or 474-byte number writer. Batch 8 ownership shares the
reserve routine. These witnesses were selected after inspection.
check.py forbids decoding the three functions of the family being placed in predict()
and repeats the predictions with the current body's operands zeroed.

object.bin contains the 702, 755 and 573-byte compiler bodies once each.
body.bin contains the three user-state bodies followed by the three ownership bodies, each group in table order.
Before placement 615, 671 and 677 bytes agree, including all 614, 663
and 663 bytes outside the four-byte object slots. The first uses seven
PC32, twelve PLT32 and three GOTPCREL. Each sibling uses seven, fourteen
and two respectively. With S + A - P, addend -4 and shared GOT slots,
all 2,212 bytes agree with no masks. Each placed body has one .text hit.
The 24-byte CIE matches for each, as does the 60-byte FDE after rebasing
the CIE pointer and initial PC. No LSDA. RELATIVE entries resolve to
serde_json/src/ser.rs locations (664,42) and (2022,9) and FDEs at
0x1680e60 and 0x1681da0, plus 0x5c54800 for the first. These are target
bindings. The executable source path prefix differs locally.
Reject 1,940 individual bit flips, 68 +8 mask shifts, 68 destination
bit flips and three truncations. records.json retains the comparisons,
slots, references, frames and hashes.

## FollowerOwnership placement

The ownership calls select three of 15 hits for the same compiler
object. Keys f and b come from the same three independent MessagePack
records. The unique 390-byte direct callee of each pretty Vault
supplies f. A 552-byte serializer in the same reserve family calls
the same 252-byte routine at +102 and +191, supplying b. Each also
supplies the memcpy slot and subtraction panic GOT reference.

|Ownership FDE [start,end)|552-byte witness|f callee|b callee|
|---|---|---|---|
|0x28ba5b0..0x28ba7ed|0x274f720|0x25a16e0|0x258e660|
|0x44a6f30..0x44a716d|0x38b6990|0x4643ed0|0x4649110|
|0x4d7f170..0x4d7f3ad|0x4d72120|0x509f0d0|0x5093e30|

Find the (2032,9) serde_json panic location in the preceding three
24-byte records relative to (2022,9). A fixed -24 assumption fails in
the first group due to an intervening (1979,9) location. RELATIVE
binds the subtraction panic to 0x1681e40. Each of these parents has
four PC32, six PLT32 and four GOTPCREL operands. Pre-placement 517,
519 and 523 bytes agree, including 517/517 outside slots for each.
The one compiled body matches the batch 8 object digest. The three
placements match 1,719/1,719 bytes, one raw hit each. All have equal
24-byte CIEs and rebased 76-byte FDEs, no LSDA. Reject an additional
1,551 bit flips, 42 mask shifts, 42 destination mutations and three
truncations. Twelve other masked hits stay outside this packet.
The imported memcpy GOT binding and libc implementation stay open.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 (59807616e, LLVM 22.1.2). The MIT patch applies to the
locked vendored batch 8 harness. Release ThinLTO, overflow checks,
opt-level 3. Use fresh directories and a common source path for each
build pair. The second variant uses two inlining attributes on
temporary serde_json sources. The vendored sources stay unchanged.
No captured or rebuilt executable is run.

```sh
d=research/work-items/RE-010-i3925-vaults-json-state
base=research/work-items/RE-007-node115-vaults-identity-batch-8
mkdir -p work/json9/{b,c}
cp -r "$base/harness" work/json9/b/
(cd work/json9/b/harness && git apply "../../../../$d/state.patch")
cp -r work/json9/b/harness work/json9/c/
cp -r src/node-runtime/vendor/serde_json-1.0.154 work/json9/c/json
cp -r src/node-runtime/vendor/serde_core-1.0.229 work/json9/c/core
sed -i 's@../../../../src/node-runtime/vendor/serde_core-1.0.229@../core@; s@../../../../src/node-runtime/vendor/serde_json-1.0.154@../json@' work/json9/c/harness/Cargo.toml
sed -i '645s/inline/inline(always)/;1599s/inline/inline(never)/' work/json9/c/json/src/ser.rs
for out in out1 out4 out5 out6; do
  case "$out" in out1|out4) src=b;; *) src=c;; esac
  CARGO_HOME=$PWD/work/json9/home CARGO_TARGET_DIR=$PWD/work/json9/$out RUSTFLAGS="-C save-temps -C codegen-units=256" cargo +1.95.0 build --locked --offline -j4 --release --target x86_64-unknown-linux-gnu --manifest-path work/json9/$src/harness/Cargo.toml
done
python3 "$d/check.py" work/json9/out{1,4,5,6} > work/json9/replay.log
cmp "$d/offline.log" work/json9/replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The two builds of each variant must agree exactly. For stored records
across different checkouts, ignore local symbol hashes and the original
source frame coordinates and FDE. Require the entire placed frame.
Use --write for the binary and JSON results, --register for the two existing vaults
shards and make catalogue for coverage. During reconstruction 440fe614c4
registered a relocation-qualified 0x28ba7f0 via serde_json 1.0.152. The
1.0.154 build here reproduces those object bytes independently. Keep
the original census evidence and prior candidate in vaults-p01.json.
Resolving those 22 slots adds no physical interval and does not imply
a unique dependency version. The other two ranges are distinct additions.

## Gaps

Four of six direct callee bodies per user-state writer match outside their slots.
The signed entry or number and time helper sizes still differ
(314/252 and 306/316 for the first, 175/474 and 306/323 or 306/316
for the others). Outlining serialize_i64 yielded 764 bytes and an
extra result test. Inlining serialize_value and outlining write_i64
instead reproduced both parent bodies. The attributes are a codegen
hypothesis. Independent raw placements for the two 474-byte callees
already exist in RE-002-node115-json-vec-integers-link. The ownership
reserve matches outside slots, while f and b still differ in size
(379/390 and 269/252). No helper bytes are added here. Transitive helpers, GOT layout, data, global unwind and
component identity remain open. No gate change.
