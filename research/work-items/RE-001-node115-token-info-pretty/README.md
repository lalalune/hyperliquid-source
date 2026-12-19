# RE-001 #3929 · Spot TokenInfo in pretty JSON

Component assets, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 0c49ae0447. Static ELF VAs. One complete blank-attribution
S3 .text FDE [0x5a288f0, 0x5a28c31).

## Evidence

The parent at 0x5a28080 loads token_infos from 0x93a224 at 0x5a280fb.
The call at 0x5a2814e reaches 0x4ffd220, whose call at 0x4ffd38f enters
this writer. Its first six keys are deployer, spec, spots, deploy_time,
deploy_gas_wei and deploy_gas_token. The last two use references to
offsets 0xf0 and 0xf8. The next seven field callees each load their own
key, from evm_contract through annotation. The call at 0x5a28b33
receives the address at +0x118. [check.py](check.py) checks each key,
the caller edges and all 31 linked operand destinations. The type
interpretation follows the earlier [MessagePack packet](../RE-001-node115-token-info-writers-dual/).
The wire names and call sites support the owner independently of adjacency.

## Comparison

[replies.rs](replies.rs) reuses the MIT TokenInfo model, adding pretty
JSON roots and a dedicated fee field. The initial probe with specialized
gas field helpers measured 799 bytes. Retaining their SerializeStruct
methods and a generic dynamic-key fee method yielded 849. Passing the
share by reference to a fixed-key helper gave 833. The build holds
serde_json 1.0.154 serialize_key out of line in scratch, as in the
[HIP-3 pretty writer](../RE-001-node115-hip3-deposit-pretty/). It remaps the
source prefix to serde_json/src. These are probe settings.

Two builds agree on [objects.bin](objects.bin). 724/833 bytes agree raw.
All 709 outside 31 four-byte PC32, PLT32 and GOTPCREL fields agree.
Each addend is -4. The [record](records.json) includes raw differences,
hashes, relative frame PCs, the two panic Locations and the Error::syntax
slot. Only the source suffix and line/column match is required for paths.
No LSDA. All 14 interpreted CFI rows agree after whitespace and PC origin
normalization. Flipping the low bit of each byte and truncating the body
rejects all 834 controls.

[offline.log](offline.log) gives each helper's source and target extent.
TokenSpec, six of seven tail field writers, struct end and reserve match
outside their own compiler fields. The fee helper remains 193 versus 55,
the key helper 522 versus 520, and collect_str 306 versus 316. All four
serialize_entry targets also differ in extent. No helper credit. Original
source partitioning, full type identity, final data placement and linked
unwind encoding remain open. No gate change. Next check which other
callers share the two gas entry specializations.

## Reproduce

Repository root on Linux x86-64. Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, GNU readelf 2.42 and rustc 1.95.0. [build.sh](build.sh)
uses the locked RE-006 TWAP harness and RE-004 hex writer, -O, checked
overflow, ThinLTO, 16 codegen units and saved object sections. Only
compiler and static analysis tools run. Initial capture used --record,
then --register and make catalogue.

```sh
set -e
p=research/work-items/RE-001-node115-token-info-pretty
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/token-pretty-a work/token-pretty-b; do
    python3 -B "$p/check.py" --check "$d" >"$d.log"
    diff -u "$p/offline.log" "$d.log"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
