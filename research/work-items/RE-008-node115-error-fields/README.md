# RE-008 #3926 · How are the consensus error variant fields written?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference dd2f2e06a8. ELF VAs with exclusive ends. Four serde_json
dependency instances under foundation. No first-party or gate credit.

## Evidence

The [Debug dispatch comparison](../RE-008-node115-error-debug/README.md)
cross-checks 46 variant name operands in 0x25fbb90..0x25fe526. The
[log](offline.log) binds five E8 calls decoded from that serializer's
FDE start to the following complete FDEs and object STT_FUNC sections.

| Entry and end | Calls | Inferred field | Raw equal | Outside RELA |
|---|---|---|---:|---:|
| 0x262c860..0x262ca25 | 0x25fbf80 | expected_ip | 410/453 | 409/409 |
| 0x262cc50..0x262cdda | 0x25fd307 | broadcaster | 356/394 | 354/354 |
| 0x262ce10..0x262cf74 | 0x25fbf66 | node_ip | 317/356 | 316/316 |
| 0x262cf80..0x262d0f2 | 0x25fbc6d, 0x25fbc8e | hardfork and expected | 335/370 | 334/334 |

The two eight-byte names are loaded by the caller at 0x25fbc61 and
0x25fbc7f. Both calls reach the same body, which passes a constant
eight to 0x25bf330. The other three bodies directly reference their
key strings. The two IP writers share the 0x26a71c0 value boundary.
The broadcaster case zeroes a 42-byte output and passes a 20-byte input
to 0x26310e0. The hardfork tail goes to 0x274b890.

All four compare the compound tag to one and share the unreachable
panic text at 0x5f2167. The Location at 0x6433ca0 points to serde_json
src/ser.rs line 747 column 42. In the pinned sources this selects the
RawValue arm of SerializeStructVariant::serialize_field. Source path
prefixes differ. The verifier checks suffix, coordinates and the
RELATIVE bindings for the path and panic slot 0x64df730.

## Implementation and comparison

The [build](build.sh) checks the digest of the existing MIT
[error enum probe](../RE-001-node115-consensus-error-fields/diag.rs).
It specializes compact serde_json on a borrowed byte vector and
changes node_ip from Ipv4Addr to NodeIp in scratch, as supported by
the Debug data. [fields.rs](fields.rs) keeps the Hardfork serializer
address visible. All four compared bodies are compiler-generated
SerializeStructVariant::serialize_field instances reached by five
relocations in the same compiled enum serializer. The verifier checks
the two Hardfork names in the caller object and the three constant
keys inside the other field methods. The equal key lengths let the
compiler specialize both Hardfork calls to a single eight-byte key
length. Without address retention that field was 1,016 bytes.

A scratch copy of serde_core gets inline(always) on the default
serialize_entry to expose the key and value writes. Direct key/value
calls in an exploratory probe gave matching body shapes but selected
a different panic site. The build uses the existing tuple line writer
lock, vendored serde_json 1.0.154 and serde_core 1.0.229, and the
[clocked writer's hex conversion](../RE-001-node115-clocked-writers/hex.rs).
These are compilation hypotheses. No private dependency graph is inferred.

Two rustc 1.95.0 builds agree. [bodies.bin](bodies.bin) holds the
unmodified object sections in table order. [census.json](census.json)
records all 40 four-byte PC32, PLT32 and GOTPCREL fields with addend
-4. [census.py](census.py) checks symbol roles, raw displacements,
data and placement as endpoint minus field VA minus four. Totals
are 1,418/1,573 raw and 1,413/1,413 outside RELA. Zero raw-equal
bodies, four relocation-qualified, all bytes equal after placement.
CIE and CFI match excluding frame links, relocated addresses and
trailing zero padding. There are no LSDAs or vtable calls in the four.

Truncation, extension and 1,573 individual low-bit mutations fail
placed comparison. Replacing node_ip with node_ix leaves the object
body unchanged and changes its literal. Widening expected to
expected_version raises the shared body from 370 to 384 bytes.

## Limits and replay

Escape and reserve match outside their own relocation fields over
552 and 142 bytes respectively. Their endpoints are logged without
new credit. The hex, IP and hardfork helpers remain 159/260, 368/365
and 621/284 bytes. The full enum serializer is 10,440 versus 10,646
bytes. No caller match is claimed. Next isolate the Equivocation
string writes and the distinct integer paths at tags 40 and 41.

From the repository root on Linux x86-64 with Python 3.12, pyelftools,
Capstone and Rust 1.95.0. Locked offline dependencies, O3, PIE,
overflow checks, ThinLTO, 16 codegen units and two LLVM threads.
Scratch files go under work/. No captured binary or probe runs.

```sh
p=research/work-items/RE-008-node115-error-fields
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/fields.rs"
bash "$p/build.sh" >work/variant-fields.log
cmp "$p/offline.log" work/variant-fields.log
objdump -d -Mintel --start-address=0x262c860 --stop-address=0x262d0f2 artifacts/node/115/hl-node
```
