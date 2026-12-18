# RE-007 #3916 · Which MessagePack sequences contain the two outcome records?

Risk, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on the RE-007-risk-settled-rmp and RE-007-risk-set-rmp work on
fa03cfabbd. Only two vendored rmp-serde dependency instances are new.
No additional first-party credit or change to a gate.

## Evidence

The entries below use ELF virtual addresses and exclusive FDE ends. Each
row has two calls into the record writers compared in RE-007-risk-settled-rmp.
The direct writer passes through the output reference. The buffered path
accumulates the serialized fields in a Vec and checks the u32 element count.

| Complete FDE | Stride | Key offset | Direct call | Buffered call |
|---|---:|---:|---|---|
| 0x413f570..0x413fd28 | 160 | 152 | 0x413f80e to 0x3c04e50 | 0x413f997 to 0x3c04aa0 |
| 0x415b170..0x415b928 | 192 | 184 | 0x415b40e to 0x3c03250 | 0x415b597 to 0x3c02f50 |

In the 552-byte caller at 0x3d33340 the literal at 0x459f58 reads sots.
After selecting it at 0x3d333e1 the caller passes the base field to
0x415b170 at 0x3d3340a. The records here have the same offsets as the
JSON pair lists in RE-007-node115-risk-question-entry. The link from
0x413f570 to the five-field record is based on both outgoing calls.
Its own caller is unknown. The map layout, field names and meaning of
the skipped word before the key are inferences. The two unlinked bodies
differ at offsets 210, 214, 304, 320 and 1423. These differences encode
row strides and key offsets. The linked calls also select different children.

## Implementation and comparison

src/node115-risk-outcome-pairs reuses the MIT outcome record models, adds
a borrowed iterator with an exact size hint and exercises collect_seq.
A slice of buckets gave a 641-byte build with a separate closure. A map
adapter and an exploratory for loop in collect_seq gave 2000 bytes.
With stock collect_seq and a dedicated iterator, the derived u64 newtype
trial matched the extent but had LEA instead of MOV at offset 318 (the
opcode after the REX prefix). Scalar u64 keys remove that difference.
These trials do not uniquely identify the source type or iterator.

Two fresh ThinLTO builds give identical compiled bodies and relocation
records. Each has 1878/1976 bytes equal raw, 1872/1872 equal outside 26
four-byte PC32, PLT32 or GOTPCREL fields with addend -4. Combined raw
3756/3952, unmasked 3744/3744. Neither is fully raw equal. records.json
lists all fields with target destinations and body hashes. bodies.bin is
unlinked Rust output only. The check verifies the FDE extents, relative
CFI rows, RIP and call operands, dynamic slots, rmp-serde panic location
and four nested object bodies including their 61 field bindings. A low
bit flip at every target byte and each one-byte shift are rejected.
Tests exercise zero and maximum keys, empty input, insertion order,
ignored hash words, record layouts and output modes. Only Rust tests ran.

## Limits

No additional helper registration. Both key writers 0x41ce7d0 and
0x41ced00 have 316 bytes but ten differences outside relocation fields
each. The differing instructions swap r14 and r15 for the tuple and
writer pointers. No register normalization applied. The two write_uint bodies at 0x3d517e0 and 0x3d51450 measure
1966/626 and 926/901 bytes built/target. Buffered tuple end 0x41d4150
measures 346/324. Other helper comparisons are local to their own
relocation masks. Linked placement, LSDA, vtables, data and the complete
risk denominator remain open. Next isolate the shared key writer
differences and trace the caller of the five-field pair sequence.

## Reproduce

From the repository root with fresh work directories, cached locked
dependencies and Python with pyelftools. The build uses the same two
temporary inline hints as RE-007-risk-settled-rmp. The packet uses that
crate as a Rust module. The stable work path below preserves Cargo crate
hashes. To regenerate the object evidence add --write on the first check.

```sh
p=research/work-items/RE-007-risk-outcome-pairs
cp -r src/node115-risk-outcome-pairs work/pair8
sed 's@work/sr8-vendor@work/pair8-vendor@g' research/work-items/RE-007-risk-settled-rmp/prepare.py | python3
for i in a b; do
  cargo +1.95.0 rustc --manifest-path work/pair8/Cargo.toml --target-dir work/p8-$i --release --offline --locked -j5 \
    --config 'patch.crates-io.rmp.path="work/pair8-vendor/rmp-0.8.14"' \
    --config 'patch.crates-io.rmp-serde.path="work/pair8-vendor/rmp-serde-1.3.0"' --bin risk_outcome_pairs -- -C save-temps
  python3 "$p/check.py" work/p8-$i
done
cargo +1.95.0 test --manifest-path work/pair8/Cargo.toml --target-dir work/p8-a --release --offline --locked -j5
python3 "$p/register.py"
make catalogue
make verify catalogue-check
```
