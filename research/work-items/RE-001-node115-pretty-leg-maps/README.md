# RE-001 #3929 · Pretty JSON LegMap serializers

Foundation, Linux x86-64 node #115. The input is artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 591b08e54d. Static analysis only. No gate change.

## Question and observations

Which two-element writers occupy rows 87910 and 87911 of the s3 residual
ledger? Both have empty attribution. ELF VAs and complete .text FDEs follow.
Subtract 0x1000 for file offsets in this region.

| Half-open range | Caller site | Element calls | Second address |
| --- | --- | --- | --- |
| 0x46dff30..0x46e0277 | 0x369df35 | 0x46e000b and 0x46e00b9 to 0x369f3d0 | base + 32 |
| 0x46e0280..0x46e05c7 | 0x461eb0d | 0x46e035b and 0x46e0409 to 0x3692b40 | base + 16 |

The first caller loads the one-byte key `l` at 0x369dedf from 0x79c6e2,
calls 0x4713ba0, then forms the argument at +0x40 at 0x369df00. In
0x369f3d0..0x369f6ad the first three qwords are skipped when zero.
The writer passes the keys t, m, u and i, with the last at +24 always
present on the success path. The other caller is the pair sequence at
0x461e710..0x461ee9e, with a decimal key via 0x4301950 at 0x461ea26.
Its value serializer calls 0x3692b40..0x3692e10 twice. This element
writer skips zero b and s fields independently. The key loads, addresses
and call instructions are recorded in census.json. These are selected xrefs.

Both bodies open an array, indent, write the first element, separate the
second with comma and newline, then close the array with the lower indent.
Each call result is tested before continuing. The PC-relative Locations
at 0x6493860 and 0x6493890 identify serde_json/src/ser.rs lines 1979
and 1989 column 9. The depth overflow slots 0x64df520 and 0x64df848
resolve to 0x1681da0 and 0x1681e40. The other GOT operand is memcpy at
0x64df508.

## Inference and limits

The field orders, widths and omission tests support ReserveLegState and
UserTokenLegState in RE-002-node115-trading-state-encoders/harness/l/src/exch.rs.
Its components.json assigns LegMap to foundation and both element types to
assets. The probe independently derives Serialize for the two first-party
LegMap instantiations. The original source identifiers, newtype boundaries
and business meaning of the two positions remain inferred. The other
monomorphizations in main keep the formatter, field and growth paths live.

The shared reserve helper at 0x43bd910 agrees on 130/130 stable bytes of
142. The probe element writers are 668 and 695 bytes versus 733 and 720.
The call roles and key evidence do not close either helper. Paths in panic
Locations differ. No helper credit, vtable inference, linked placement,
full caller inventory or whole-ELF equivalence is claimed.

## Implementation and controls

Two clean rustc 1.95.0 builds produce the same two 839-byte object bodies.
Both qualify only after masking the 17 four-byte PC32, PLT32 and GOTPCREL
fields per function (addends -4). Each has 771 raw-equal bytes and all
771 non-relocation bytes agree. The CIE and CFA programs and ranges agree
without LSDA. bodies.bin holds the object bytes. census.json retains the
target hex, hashes, masks, resolved operands and direct helper results.

Swapping the compiled instantiations fails at the unmasked stride byte
+263. Each stable byte flip fails independently. A flipped displacement
fails destination validation even though the masked comparison passes.
Shortening the unwind range fails. The Rust test checks omission, ordering,
zero, maximum u64 and both sizes on the probe. It executes no captured code.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7
and rustc 1.95.0. Use a fresh build directory. Cargo runs locked and
offline with two jobs, ThinLTO, 16 codegen units, opt-level 3, overflow
checks and -Csave-temps. No vendor patches are applied.

```sh
p=research/work-items/RE-001-node115-pretty-leg-maps
python3 "$p/census.py" work/pretty-leg-maps --build
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial generation used census.py --write and register.py --register,
then make catalogue. Next compare field writer inlining in 0x369f3d0
and 0x3692b40 before extending the helper claim.
