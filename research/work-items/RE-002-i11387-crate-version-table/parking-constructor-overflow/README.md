# RE-002 #11387 · Which constructor overflows can identify the release?

Foundation, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7a537eb6261ecfbb2591bab9bdfcadfacaab2998. Only this packet changes.

## Evidence

The [constructor](../parking-constructor-cgu/README.md) previously
placed three references using line and column. [Static log](offline.log)
follows their conditional branches, location loads, linked relative
pointers and indirect calls from the 590-byte FDE at ELF VA 0x5bb6460.

| Branch | Location record | Source line, column | Inferred checked operation | Helper |
|---|---|---|---|---|
| 0x5bb6479 | 0x64bd5c8 | parking_lot.rs 71,24 | thread count times three | 0x1681dc0 |
| 0x5bb64a4 | 0x64bd5e0 | num/mod.rs 1400,5 | next power of two | 0x1681da0 |
| 0x5bb657d | 0x64bd5f8 | parking_lot.rs 78,43 | 32-bit bucket seed increment | 0x1681da0 |

The last two share an addition panic despite different caller records.
This identifies compiled error paths without asserting runtime reachability.
Both helpers forward the location in rdx to panic_fmt through 0x64df6b8.

## Implementation and comparison

For parking_lot_core 0.9.10 and 0.9.12 the unmodified build path
reproduces the sysroot location alone. With the vendor prefix explicitly
remapped to the observed target prefix, all three 24-byte records
and both distinct paths (73 and 75 bytes) agree. The 220 bytes count
each path once and include zero pointer fields before loading. Each
RELATIVE addend is followed independently. Path agreement is conditional
on remapping. Wrong location substitutions and one-byte path shifts fail.

Each mapped probe reproduces two full 25-byte sysroot FDEs, 17/25 raw
each and 25/25 after signed S-4-P placement of one PC32 literal and
one GOTPCREL call per body. No masks. Both linked message slices
match the object sections and the 28 and 33 target bytes at 0x46eadd
and 0x46eaf9. Immediate values 57 and 67 encode twice the lengths
plus one. Endpoint, field and shifted literal controls reject.

## Reproduce

First follow the constructor packet through both builds including
its archive, FDE index, offline cache and license requirements.
From repository root build two more Rust 1.95.0 ThinLTO probe sets
using the same locked allocator. No image execution.

```sh
set -e
q=research/work-items/RE-002-i11387-crate-version-table/parking-constructor-overflow
w=work/i11387dec
sed 's@CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1@RUSTFLAGS="--remap-path-prefix=$d/core=/home/ubuntu/hl/code_Mainnet/z_vendor/parking_lot_core" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1@
s/for kind in jem system/for kind in jem/' "$w/build" >"$w/mapped"
for n in c d; do
  bash "$w/mapped" "$w/$n" work/jc11387
done
python3 -B "$q/compare.py" "$w/a" "$w/c" >"$w/first"
python3 -B "$q/compare.py" "$w/b" "$w/d" >"$w/second"
for f in "$w/first" "$w/second" "$q/offline.log"; do
  sed -E '/^record .* False$/s/0x[0-9a-f]+ False$/VA False/' "$f" >"$w/compare.log"
  if [ "$f" = "$w/first" ]; then cp "$w/compare.log" "$w/ref2"; fi
  cmp "$w/compare.log" "$w/ref2"
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

[Second run differences](second.diff) are confined to the unmapped
negative control path addresses. The local path length in that control
depends on checkout location. Neither release is eliminated. Retain
node115-std-1681da0 and node115-float-core-1681dc0. No new registry
coverage or gate. Next isolate the Condvar call offset changes under
the same partition setting. Full graph, panic runtime and ELF remain open.
