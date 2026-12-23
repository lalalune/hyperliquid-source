# RE-004 #3908 · Place the perpetual price band from spot data references

Assets cross-component evidence for Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision `27847f995866cd76ca3c8e3b50179e18757df873`.
Independent Rust comparison against two existing windows. Retain their
risk and l1-shared ownership. No additional coverage or gate requested.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12.3
and Capstone 5.0.7, run

```sh
d=research/work-items/RE-004-node115-order-band-source/perp-band-placement
sha256sum -c "$d/MANIFEST.sha256"
bash "$d/check.sh" | diff -u "$d/result.log" -
```

check.sh records the exact build flags. It builds the existing band crate
as a constants provider, compiles both comparison objects twice, compares
each pair, and links the first unplaced objects into a local Rust test.
Only that test runs. The capture is read as data. The parent records.json
holds the original decoded rows. result.log includes the raw compiler and
target bytes, object hashes, all relocation records used and mismatch lists.

## Evidence

ELF VAs are half-open FDE ranges. The direct output projection in perp.rs
models a status at +0 and an active binary64 value at +8. RSI and RDX are
unused incoming positions of unknown type. RCX supplies the key. The early
success path leaves the payload intact. An initial enum experiment produced
230 bytes, and writing status before computing the percentage reversed
the order of the final multiply and status store. Computing the value first
produces the observed instruction order without assembly.

| VA | Extent | Object equal | After placement |
|---|---:|---:|---:|
| 0x4488300..0x44883e3 | 227 | 195 | 227 |
| 0x421a520..0x421a67b | 347 | 283 | 347 |

The unplaced gate equals the prior registry source byte for byte. Its eight
references can be predicted without reading any gate displacement. The only
R_X86_64_RELATIVE slot for the exemption FDE is 0x64e5ae8. The spot FDE
[0x3c0f840,0x3c0fb01) gives one destination each for the three scalar
constants -1, 1 and 100 despite 4, 47 and 17 occurrences in .rodata.
The four scalar uses include -1 twice. For 16-byte constants, select the
first identical .rodata span and require 16-byte alignment. Three gate
vectors and fourteen helper vectors occur once. Two helper vectors occur
five times each, so first occurrence is a layout inference.

## Implementation and comparison

compare.py checks the symbol extents and pairs every RIP-relative operand
with its ELF64 RELA record. Capstone 5.0.7 reported size 2 on a 66-prefixed
PCMPEQB displacement. Use the relocation type, field offset and instruction
end to establish the four bytes. Apply S + A - P for PC32 or the selected
slot + A - P for GOTPCREL, with A = -4. All other bytes come directly from
rustc. No masks. Both complete placed bodies agree. Shifting each of 24
referents by eight and toggling bit zero at each of 574 positions independently
fails equality. The linked test passes 10,000 parent Python reference cases,
eight exemptions and 160 changed keys, including output address and inactive
payload checks. NaN payload bits remain unspecified.

## Results and limitations

Controller candidate for replacement of `node115-fp-w7-risk-4488300` only,
keeping its prior evidence. Use perp-placed.bin offset zero, length 227,
SHA-256 `741c0543fc21a86b14c38f300baaa3ffbff243133e98adfb67546bf52d146638`,
zero masks, 32 additional raw matches. This file is the replayed compiler
output for registration. The helper already has raw equality under
`node115-fp-w8-l1-shared-421a520`. Neither increases the denominator.

Target layout and helper entry are inputs. Original type names, the full
result layout, unwinding, original linker recipe and whole ELF remain open.
Next compare the complete spot gate including its multi-entry call paths.
