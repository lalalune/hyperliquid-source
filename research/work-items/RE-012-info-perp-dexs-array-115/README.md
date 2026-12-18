# RE-012 #3921 · How does perpDexs serialize absent records?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 6c7e8e3fb0 plus the [array writer probe](../RE-012-info-array-writers-115/).
All addresses are linked ELF virtual addresses with exclusive ends.
Static analysis and offline compilation only. No captured code ran.

## Evidence

The [response envelope](../RE-015-node115-perp-dexs-response/) associates
perpDexs with response tag 37. [census.py](census.py) rereads entry 35
of the signed relative table at 0x642598, resolving to 0x2f00d56. At
0x2f00d60 the selector calls 0x2ef5530. At 0x2ef5581 that wrapper
calls 0x2eb4e10. [census.json](census.json) retains the caller edges,
branch bytes, relocation records and complete negative comparisons.

The sequence writer emits `[` before testing length at 0x2eb4e43.
Zero length branches to the closing bracket check. The first record
uses overflow in zero minus its first word to select `null` for exactly
0x8000000000000000. A singleton skips the comma loop. Later records
compare the same sentinel directly at 0x2eb4f1b after a comma. Both
the null and present paths advance 272 bytes. The calls for present
records at 0x2eb4e7a and 0x2eb4ee6 return a nonzero error through the
same exit at 0x2eb4eab, skipping the closing bracket.

## Implementation and comparison

[ser.rs](ser.rs) independently models a vector of optional records,
using the two observed string fields at +0 and +24. Padding represents
unknown fields. The result supports an Option niche in the first String.
The build and checks reuse the MIT array writer probe and locked
dependencies of src/node115-risk-question-entry. This is a Serde
specialization allocated to the response path, tagged vendored-crates.

The complete FDE 0x2eb4e10..0x2eb4ffa matches 469/490 raw bytes of
[bodies.bin](bodies.bin). Of 49 same-size single-start FDEs only this
one matches outside seven 4-byte PLT32 fields. Placement writes the
target-informed destination minus four minus field VA. Two edges
select 0x2f151b0 and five select 0x2ef3770. All 490 bytes then match.
A one-byte shift of each destination and a first-opcode flip fail.
CFI matches and there are no LSDA sites. The PIC build instead produces
503 bytes with two indirect row calls. Reserve matches after placement
in both builds. Its grow helper matches only in PIC, with the static
build at 229 versus 233 bytes. Neither helper earns new credit.

The row projection at 0x2f151b0 is 280 versus 603 bytes. The remaining
fields, nested serializers, registry mapping, full linked unwind data
and component identity remain open. Next trace the subDeployers call
through 0x2f16080. No gate change.

## Reproduce

Run from the repository root with cached dependencies and fresh output
directories. [offline.log](offline.log) includes versions and two replays.
[build.sh](build.sh) pins rustc 1.95.0, checked overflow at optimization
level 3, 16 rlib and four ThinLTO staticlib codegen units.

```sh
set -eu
p=research/work-items/RE-012-info-perp-dexs-array-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/ser.rs"
for d in work/i29A work/i29B; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c dexs.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i29A/dexs.sha256 work/i29B/dexs.sha256
```
