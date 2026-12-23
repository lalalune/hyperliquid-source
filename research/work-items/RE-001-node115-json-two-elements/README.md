# RE-001 #3929 · Two-element JSON arrays

Info API allocation, vendored-crates dependency. Linux x86-64 hl-node
#115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f1027c6834. Static analysis only. ELF VAs with exclusive ends.

## Evidence

| Caller edge | Serde [T, T] writer FDE | Element writer | Stride | Raw |
|---|---|---|---:|---:|
| 0x2ebe1fa jump | 0x2f01c60..0x2f01d4e | 0x2f16640 | 24 | 220/238 |
| 0x2ec5705 call | 0x2f01e20..0x2f01f0e | 0x2edf980 | 8 | 218/238 |

Both callers are registered SerializeMap entries. The [outcome row](../RE-012-i3921-info-api-outcome-meta-115/)
uses the first entry for sideSpecs. The second entry tests the byte at
[RBX] and passes RBX+8 to the array. The element targets establish a
name record and a quoted amount respectively. The Scale name is a
layout hypothesis. No particular API key for that entry is assumed.

Both bodies append an opening bracket, call the element serializer,
append a comma, advance to the second element, invoke the same serializer
and append a closing bracket. A nonzero return bypasses the remaining
writes. Three cold capacity paths reach 0x2ef3770. Source symbol ownership
is serde_core::ser::impls Serialize for [T; 2] in both objects.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2,
Python 3.12.3, Capstone 5.0.7 and cached locked dependencies.

```sh
set -eo pipefail
d=research/work-items/RE-001-node115-json-two-elements
bash "$d/build.sh" array-first
bash "$d/build.sh" array-second
python3 -B "$d/check.py" work/array-first work/array-second | diff -u "$d/offline.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

build.sh copies the MIT outcome harness and exact Cargo.lock under work/,
adds a Scale pair entry and takes both function addresses to preserve
the standalone specializations. Adding the pair alone produced no 238-byte
instance. The profile is O3 ThinLTO with 16 CGUs, serde_core 1.0.228 and
serde_json 1.0.154. These are probe versions. The two bodies cannot
distinguish nearby Serde releases. Use --write to refresh evidence and
--register for the vendored shard.

## Comparison and limits

Two clean builds agree. Each full STT_FUNC matches one complete FDE
among all same-length starts. Two distinct bodies, zero raw-equal,
438/476 raw, 436/436 outside ten PLT32 operands. At +45 and +98
the symbol names select the row. At +162, +195 and +228 the same
reserve symbol is used. All fields have width four and addend -4.
The unplaced bodies differ only at +63, the stride. Cross-placement,
each single low-bit mutation, one-byte extent changes and shortened
FDEs are rejected. Normalized CIE and CFA agree. Neither has an LSDA.
comparison.json preserves target hex, source hashes, references,
caller instructions, helper observations and frame programs.

The same-build 214-byte Side and 142-byte reserve functions agree
outside their own fields. Their transitive operands remain outside
this comparison. The Scale helper is 258 bytes against 227. An
experimental formatter in the same crate produced 131 bytes. The
[separate 227-byte writer](../RE-012-info-amount-chain-115/) is checked
against the target including all seven destinations and the slot
pointing at 0x44a61d0. These already registered helpers receive no
additional credit. No acceptance change. Next test whether separating
the formatter crate can resolve the remaining Scale discrepancy while
preserving both arrays in one build.
