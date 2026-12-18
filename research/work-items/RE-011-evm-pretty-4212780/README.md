# RE-011 #3918 | Pretty JSON Reth115 block and sealed header

Component evm, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4e024ea5ff. Which serializer does the block wrapper call and in
what order does the nested header write its fields?

## Evidence

ELF VAs, exclusive ends. The direct calls below are checked by decoding
from the enclosing FDE start. These are selected xrefs, not a census.

| Inferred type | Call sites | Complete FDE | Raw equal | Outside RELA |
|---|---|---|---|---|
| Reth115Block | 0x434b54c, 0x466b862 | 0x4212780..0x4212b48 | 879/968 | 864/864 |
| SealedBlock (control) | 0x42128ef | 0x44ef190..0x44ef47c | 673/748 | 668/668 |
| SealedHeader | 0x44ef23a | 0x44f1570..0x44f1862 | 676/754 | 674/674 |

The outer writer calls 0x430aad0 with destination rsp+0x370 and then
0x176b890 via GOT 0x64e22d0 with destination rsp+8. This fits cloning
and converting to wire form. At 0x42127b5 it checks the indent word at
serializer+24 against u64::MAX before incrementing it. It escapes Reth115
(0x7c8b3a) via 0x46708b0 and delegates to the sealed block. Cleanup
includes a call to 0x4232570 on both normal and unwind paths.

The sealed block writes header then body (0x44ed0d0). Its first field
writes hash (0x459eb4) before header (0x7d3580), passing input+0x300 to
0x3d3f8d0 at 0x44f161e and input+0 to 0x432a7f0 at 0x44f1686. A nonzero
return at 0x44f1623 skips the second key. The hash callee constructs a
66-byte prefixed hex string. Its registered twin at 0x4e2f650 is consistent
with this interpretation. No new credit for the hash, block control
(node115-harness-rematch-05-44ef190), or other callees.

## Implementation and comparison

build.sh uses the existing MIT RE-011-node115-evm-reth115-json-22eb100
harness and lock, including auxiliary serializer instantiations. clone.rs
outlines the block clone. sealed.rs makes the two field writes explicit
and hex.rs models the prefixed hash. Rust 1.95.0, serde 1.0.229 and
serde_json 1.0.154, release opt-level 3 with overflow checks, ThinLTO,
16 final-crate codegen units, remapped serde_json path. This is a codegen
probe. The inherited layout stand-ins and dummy sealing logic are unsuitable
for computing real blocks. Two clean builds reproduce bodies.bin and
census.json. Reverting to derived Clone gives 1482 bytes for the wrapper.
Serializing the hash as a byte array gives 677 for the sealed header.

Both new functions are relocation-qualified, zero fully raw equal.
1,555/1,722 bytes agree raw and 1,538/1,538 outside 46 disjoint four-byte
PC32, PLT32 or GOTPCREL fields with addend -4. census.json retains
native hex, raw differences, object symbols, decoded destinations, helper
results and data. Each symbol maps to a single destination per body and
vice versa. Literals and panic Locations agree including resolved paths.
memcpy and _Unwind_Resume are checked by import and slot. CFI agrees
excluding placement and four extra trailing DW_CFA_nop bytes in the
wrapper object. The wrapper LSDA matches over the object table length.
Neither inner writer has an LSDA.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33 and Capstone 5.0.7. Offline and static only.

```sh
D=research/work-items/RE-011-evm-pretty-4212780
W=$(mktemp -d work/pretty.XXXXXX)
for i in a b; do
  bash "$D/build.sh" "$W/$i"
  python3 -B "$D/census.py" "$W/$i/target/release/deps"
done
python3 -B "$D/negative.py" "$W/a/target/release/deps"
for i in derived-clone array-hash; do
  bash "$D/build.sh" "$W/$i" "$i"
  nm -S "$W/$i"/target/release/deps/evm_json_pretty_22eb100-*.rcgu.o | grep -E '(Reth115Block|SealedHeader).*9serialize'
done
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_register_census_delta.py tests/test_byte_windows_io.py tests/test_evm_reth115_json_22eb100_115.py tests/test_evm_block_wire_176b890_115.py
make verify catalogue-check
```

Use census.py --write only to regenerate, then python3 -B "$D/register.py"
and make catalogue. offline.log records truncation, shift, opcode,
individual relocation omissions and 119 target mutations including the
control. The comparator checks helper text modulo its own RELA fields,
without claiming recursive linkage.

## Results and limitations

Five modeled callees differ in extent (candidate/target). Clone at
0x430aad0 is 447/1975, conversion at 0x176b890 is 606/463, body drop at
0x4232570 is 325/429, hash at 0x3d3f8d0 is 409/324 and header at
0x432a7f0 is 564/1472. Separate registrations for conversion, drop and
hash do not fix this build. Vtable contents, CIEs, final placement,
full type ownership and component denominator remain open. No gate
request. Next compare the inner header with a full field serializer.
