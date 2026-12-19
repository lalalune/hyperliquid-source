# RE-011 #3918 | JSON record fields under TransactionSigned

Linux x86-64 artifacts/node/115/hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference d921ef5397, [compact block experiment](../RE-011-evm-compact-5b63c30/README.md).
Can the archive pretty writer and the compact writer's unresolved
signature entry be explained by the same field model?

## Evidence

ELF VAs with exclusive ends. Each row covers one complete FDE and
one equal-length post-ThinLTO STT_FUNC. Only the first is allocated
as first-party evm code. The other four are shared serde or Alloy
instances. The compact parent 0x5b64260 has prior credit.

| Model | Caller and site | FDE | Raw equal | Outside RELA |
|---|---|---|---:|---:|
| Pretty signed wire record | 0x5097b40 at 0x5097cef | 0x5b640d0..0x5b6425f | 348/399 | 343/343 |
| Pretty entry | 0x5b640d0 at 0x5b64135 | 0x50a0a40..0x50a0b29 | 212/233 | 209/209 |
| Pretty fields | 0x50a0a40 at 0x50a0ad7 | 0x5ae52c0..0x5ae551a | 528/602 | 522/522 |
| Compact entry | 0x5b64260 at 0x5b642ac | 0x508f730..0x508f8fe | 432/462 | 426/426 |
| Compact fields | 0x508f730 at 0x508f829 | 0x5ae4b00..0x5ae4c6e | 323/366 | 322/322 |

The first row checks indentation against u64::MAX, increments the
depth and writes an opening brace. The signature is at +224 and the
transaction at +0, as in the compact parent. At 0x5b6418f the pretty
writer emits a colon and space before calling 0x5b62270.

At 0x50a0a8a the entry loads the byte at +64 and copies two 32-byte
values to rsp+32 and rsp+64. At 0x50a0ab6..0x50a0ad1 it sets two
tags to 1 and stores the same zero-extended byte at rsp+8 and rsp+24.
The next call writes r, s, yParity and v in order. The compact fields
writer uses the same literals and branches at 0x5ae4ba7 on the tag
for the last field. The duplicated value and conditional v agree with
the JSON representation in src/node115-db/vendor/alloy-primitives-1.7.3/src/signature/sig.rs.
The check is limited to serialization of existing record data.

## Implementation and comparison

fields.rs independently models the two optional quantities and the
96-byte temporary. build.sh reuses the prior locked MIT harness and
substitutes this record. With one parity field and no temporary the
pretty parent was 467 bytes against 399. Inlining the projection and
keeping the fields writer out of line reproduces all three pretty
rows together. The compact Buf build matches the fields but gives
450 bytes against 462 for the entry. The to_vec build matches the
entry but gives 372 against 366 for the fields. No joint link claim.

Two clean builds for each profile give the same five relocation-qualified
rows. Zero raw-identical, 1,843/2,062 raw bytes and 1,822/1,822 outside
60 nonoverlapping four-byte PC32, PLT32 and GOTPCREL fields with
addend -4. bodies.bin concatenates the unmodified object bytes.
census.json retains target hex, raw differences, field destinations,
symbols, data, GOT slots, CFI and helper comparisons. Each call site
is decoded from its caller FDE start. No LSDA on the five bodies.

## Reproduce

From repository root on Linux x86-64, Python 3.12, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0 and LLVM 22.1.2. Release optimization,
overflow checks, two final codegen units, ThinLTO, serde 1.0.229
and serde_json 1.0.154.

```sh
S=research/work-items/RE-011-evm-json-fields-5b640d0
W=$(mktemp -d work/evm-fields.XXXXXX)
(cd "$S" && sha256sum -c MANIFEST.sha256)
for profile in pretty compact vec; do
    for x in a b; do bash "$S/build.sh" "$W/$profile-$x" "$profile"; done
    if [ "$profile" != vec ]; then
        bash "$S/build.sh" "$W/$profile-key" "$profile" renamed
    fi
done
for x in a b; do
    python3 -B "$S/census.py" "$W" "$x" > "$W/$x.log"
    cmp "$W/$x.log" "$S/offline.log"
done
bash "$S/test.sh" "$W/pretty-a"
python3 -m pytest -q tests/test_evm_{block_wrapper,block_writers,reth115_json_22eb100,block_wire_176b890}_115.py
```

For regeneration use --write on census.py, then python3 -B "$S/register.py"
and make catalogue. offline.log includes failures on altered key data
with unchanged code. Extent changes, shifts, each omitted field and
one bit flip per unmasked byte fail. tests.log covers the independent
harness only. Controls include both parity values and an absent v.

## Limits

The 0x5b62270 payload probe is 5,301 bytes against 6,445. The key,
reserve, end_object and U256 helpers also have extent mismatches.
See offline.log for every direct destination. Helper credit excludes
all comparisons outside the table. Transitive operands, concrete
vtables, CIE placement, original dependency revisions, indirect
callers and the component denominator remain open. No captured
execution or gate request. Next check the shared quantity field
instances in the transaction enum at 0x5b61290.
