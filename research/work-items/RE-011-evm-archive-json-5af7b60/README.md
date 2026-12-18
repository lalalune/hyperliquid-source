# RE-011 #3918 | Archive block JSON at 0x5af7b60 and 0x5af7fd0

Component evm. Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c4898211e5. Can a single Rust build account for both Reth115 writers
next to the registered MessagePack wrapper 0x5af7a60?

## Evidence

These are ELF VAs with exclusive ends. The direct edges are verified
from each enclosing FDE start. Indirect callers were not enumerated.

| Inferred serializer | Parent and edge | FDE | Raw equal | Outside RELA |
|---|---|---|---|---|
| Pretty | 0x507d8e0 call 0x507d952 and 0x547fd60 call 0x547fe6c | 0x5af7b60..0x5af7fc9 | 1014/1129 | 997/997 |
| Compact | 0x507c540 tail jump 0x507c5fa | 0x5af7fd0..0x5af82ba | 667/746 | 658/658 |

Both start by calling 0x5ba73c0, then use the RELATIVE slot 0x64e22d0
to call 0x176b890. Both reference Reth115 at 0x93e49a, header at
0x93ede9 and body at 0x459e94. This fits cloning a block and converting
it to the wire enum before writing its tagged JSON object. The first
writer checks the indent at serializer+24 against u64::MAX at 0x5af7b99,
emits a newline at 0x5af7be2, calls key writer 0x510d230 twice and
end_object 0x5b56530 twice. Panic Locations resolve to ser.rs at
664:42 and 2022:9. The second writer directly emits punctuation and
passes the two fields at rsp+0x18 and rsp+0x338 to 0x509ad90 and
0x509b080. Its error path calls 0x5c54800 via slot 0x64e0b08.
Both invoke a vtable drop at +32 and call 0x5b1c460 on the body.

## Implementation and comparison

build.sh reuses the MIT RE-011-node115-evm-reth115-json-22eb100 Rust
harness and lock, plus the generic clone and two explicit field writes
from RE-011-evm-pretty-4212780. Instantiate both serde_json writers
over the same map. Keep the clone out of line, inline the sealed block
serializer and use four final-crate codegen units. With three units the
individual pretty and compact probes gave 1153 and 744 bytes. At four
units the compact build reloads the vector length after writing the
opening brace, consistent with 0x5af8019. This is a compiler experiment.
The actual crate partition and original Rust names remain unknown.

Two complete relocation-qualified bodies, zero raw-identical and zero
unmatched in this selection. bodies.bin concatenates unmodified object
text. census.json records target hex, raw differences, exact symbols,
signed operand destinations and helper results. Only 55 disjoint four-byte
PC32, PLT32 and GOTPCREL fields with addend -4 are excluded. The two
format_escaped_str_contents symbols alias one object section at the same
offset and map to one target 0x50a3510. No helper or prior window is
counted here. The CFI programs and LSDA bytes over the object table
lengths agree. Final CIE placement and personality linkage remain open.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, rustc
1.95.0 (59807616e), LLVM 22.1.2, serde 1.0.229 and serde_json 1.0.154.
Offline release, opt-level 3, overflow checks, ThinLTO. From repo root
with a fresh scratch directory run

```sh
D=research/work-items/RE-011-evm-archive-json-5af7b60
W=work/iter71
mkdir -p "$W"
(cd "$D" && sha256sum -c MANIFEST.sha256)
for f in first second renamed; do bash "$D/build.sh" "$W/$f" "$f"; done
for f in first second; do
    python3 -B "$D/census.py" "$W/$f" "$W/renamed" > "$W/$f.txt"
    cmp "$D/offline.log" "$W/$f.txt"
done
python3 -m pytest -q tests/test_evm_{block_wrapper,block_writers,reth115_json_22eb100,block_wire_176b890}_115.py
```

Use --write on the census command to regenerate the packet, then
python3 -B "$D/register.py" and make catalogue for the registry.
offline.log retains both renamed-key failures despite identical function
bytes. Short, long and shifted bodies, individual field omissions and
one bit flip at every unmasked byte are rejected.

## Limits

The model uses stand-ins for block contents and sealing. Eleven distinct
helper bodies agree outside their own fields. Five have different extents,
including the model conversion despite a separate reconstruction of
0x176b890. The other mismatches are the clone, body drop and pretty
header and body serializers. Transitive relocations, actual vtables,
helper data, final link, behavior and the component denominator remain
open. No captured execution or gate request. Next compare the header
writer at 0x5b63d50 against the sealed hash and header field model.
