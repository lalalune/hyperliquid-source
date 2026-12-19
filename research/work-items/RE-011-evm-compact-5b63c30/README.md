# RE-011 #3918 | Compact block JSON from the archive writer

Linux x86-64 artifacts/node/115/hl-node, release #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 4256faeeea. Which records are reached through the two
serialize_entry calls of [the compact archive writer](../RE-011-evm-archive-json-5af7b60/README.md)?

## Evidence

ELF virtual addresses, ends exclusive. Each entry below has one FDE,
a complete compiled STT_FUNC with the same extent and matching CFI.
The last three rows are shared dependencies. The first three
are evm wire records, following the pretty pair and the independently
reconstructed [signed wire reader](../RE-011-evm-json-tx-1eddfc0/README.md).

| Inferred writer | Complete FDE range | Raw equal | Equal outside RELA |
|---|---|---:|---:|
| SealedHeader | 0x5b63c30..0x5b63d46 | 251/278 | 250/250 |
| BlockBody | 0x5b5f190..0x5b5f2d0 | 286/320 | 284/284 |
| TransactionSigned | 0x5b64260..0x5b64376 | 251/278 | 250/250 |
| Alloy Header | 0x5ae09c0..0x5ae0e16 | 968/1110 | 954/954 |
| serde transactions entry | 0x5070650..0x50708de | 612/654 | 602/602 |
| serde extraData entry | 0x507a4c0..0x507a648 | 362/392 | 356/356 |

At 0x5af80bf and 0x5af8113 the parent at 0x5af7fd0 calls
0x509ad90 and 0x509b080. Their tail jumps at 0x509ae4a and
0x509b13a lead to SealedHeader and BlockBody. The former emits hash
from +0x300 before header. The latter passes transactions, ommers and
withdrawals at +0, +24 and +48. Its FDE ends exactly where the
[pretty writer](../RE-011-evm-archive-fields-5b63d50/README.md) begins.

The transactions entry at 0x5070650 calls 0x5b64260 for the first
and subsequent elements at 0x507072c and 0x5070776. It advances by
304 bytes at 0x5070741. The element passes signature at +224 then
transaction at +0. The ommers entry at 0x5081f20 advances by 768 at
0x5082012. Its two calls and the sealed header's nested entry at
0x5093410 reach one Header writer. The first fifteen names through
nonce precede eight conditional writes. The checks at 0x5ae0c60 and
0x5ae0d9d guard baseFeePerGas and slotNumber. Thirteen names are
direct references and ten reside in 55-byte serialize_field helpers.

## Implementation and comparison

The prior RE-011-node115-evm-block-writers experiment excluded
0x5b5f190 because it used a stand-in BodyWire. This build instantiates
the actual nested record shapes together. block.rs supplies the
wrappers. build.sh reuses MIT reader declarations for the five
transaction variants, adapting quantity attributes for serialization,
and the Header, quantity, buffer and locked harness sources named in
the script. These models are scoped to in-memory JSON. Payload details
including parity formatting and borrowed Data ownership remain
assumptions. The ordinary to_vec probe gave 284 and 326 bytes for
the sealed header and body with the older layout harness. Buf writes
a single byte before incrementing the stored length, as at 0x5b64280.

A second instantiation uses to_vec with these same types. It reproduces
the transactions loop and extraData entry. At 0x5ae0c07 the Header
calls 0x507a4c0, which writes a colon, loads +8 and +16 from the
value at 0x507a566 and calls 0x50b46e0. Both entries reference the
same panic text and ser.rs Location at 0x64a1ea0 (641:42). Their
enclosing BlockBody and Header probes grow to 326 and 1113 bytes.
The signed element grows to 284. These are separate comparisons
and cannot establish a jointly matching link.

Two clean builds per profile agree on six relocation-qualified bodies.
Zero raw-identical and zero unmatched in this selection. Three evm
records total 788/876 raw and 784/784 outside fields. The shared
Header is counted once. bodies.bin contains unmodified compiler text.
census.json retains raw target hex, hashes, differences, field offsets,
symbols, destinations, literals, unwind data and thirteen selected edges
decoded from enclosing FDE starts. Only 84 disjoint four-byte PC32,
PLT32 or GOTPCREL fields with addend -4 are masked. The syntax GOT
slot 0x64e0b08 resolves to 0x5c54800. No LSDA on these six bodies.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone
5.0.7, pyelftools 0.33, rustc 1.95.0 and LLVM 22.1.2. The locked
serde 1.0.229 and serde_json 1.0.154 harness uses release optimization,
overflow checks, ThinLTO and two final codegen units.

```sh
D=research/work-items/RE-011-evm-compact-5b63c30
W=$(mktemp -d work/evm-compact.XXXXXX)
(cd "$D" && sha256sum -c MANIFEST.sha256)
for x in first second renamed; do bash "$D/build.sh" "$W/$x" "$x"; done
for x in first second; do
    bash "$D/build.sh" "$W/$x-vec" vec
    python3 -B "$D/census.py" "$W/$x" "$W/renamed" "$W/$x-vec" > "$W/$x.log"
    cmp "$D/offline.log" "$W/$x.log"
done
bash "$D/test.sh" "$W/first"
python3 -m pytest -q tests/test_evm_{block_wrapper,block_writers,reth115_json_22eb100,block_wire_176b890}_115.py
```

For regeneration only, pass --write to census.py, then run
python3 -B "$D/register.py" and make catalogue. offline.log records
rejections of each same-width key edit despite unchanged object code.
The comparator also rejects a shifted or resized body, each omitted
field and a bit flip at each unmasked position. tests.log covers the
independent Rust harness, including None versus empty withdrawals,
two transactions, quantity limits, layout and conditional header keys.

## Limits

In the Buf build twelve direct helpers agree outside their own fields. Twelve differ
in extent, including the 653 versus 654 byte transactions and ommers
entries. In the to_vec build the escaping helper and panic function
agree outside fields. The reserve and prefixed byte helpers differ
at 127/142 and 453/235 bytes. Only the six rows above are counted. Recursive helper operands, concrete vtables,
actual fork revisions, final CIE and relocation placement, indirect
callers and the component denominator remain open. No captured binary
execution or gate request. Next compare the TransactionWire writer at 0x5b61290, reached through the transaction entry 0x506a2b0.
