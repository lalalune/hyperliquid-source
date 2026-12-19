# RE-011 #3918 | Eip7702 authorization list item JSON

Linux x86-64 artifacts/node/115/hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference c58ac3e4bb, [TransactionWire](../RE-011-evm-wire-json-5b61290/).
Does authorizationList reach the same six-field record in both JSON formats?

## Evidence

Starting at the Eip7702 arms, census.py follows the actual rel32 calls
and the corresponding object symbols through the field and list writers.
The six already registered ancestors match outside their object relocation
fields and are controls only. ELF VAs and exclusive ends follow.

| Format | Call chain by instruction VA | Full item FDE | Raw equal | Outside RELA |
|---|---|---|---:|---:|
| Compact | 0x5b61609 → 0x5b66874 → 0x507a30c and 0x507a356 | 0x5b64ad0..0x5b64c47 | 318/375 | 315/315 |
| Pretty | 0x5b62994 → 0x5b67504 → 0x50816cf | 0x5b647e0..0x5b64ad0 | 653/752 | 648/648 |

0x507a31e and 0x507a35b advance by 128 bytes. The compact record
writer sends +0 to the chainId writer, +104 for address, a reference
to +96 for nonce, +124 for yParity, +32 for r and +64 for s. Both
writers match all six keys in that order. The observation at 0x507696a
and 0x5091c17 is a byte load. The comparisons against 99 and 10 and
the digit-pair table at 0x91b2fc support a decimal u8 representation.
This is a serialization inference only. No validity rule for these
values follows from these writers.

## Implementation and comparison

Use the MIT reader declarations adapted to Serialize by the prior
packet, including quantities.rs and the two-unit writer profiles. Two
clean builds per format reproduce the same complete STT_FUNCs. The
three-unit controls gave 418 and 727 bytes. Two new first-party evm
FDEs, 971/1127 equal raw, 963/963 outside 41 PC32, PLT32 and GOTPCREL
fields of four bytes with addend -4. Neither is raw-identical.
bodies.bin preserves the object bytes. census.json records all raw
differences, decoded operands, direct helper comparisons, CFI, caller
edges, digit pairs and stride instructions. Neither body has an LSDA.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0, LLVM 22.1.2 and cached locked crates.
The prior build uses release optimization, ThinLTO and overflow checks.

```sh
P=research/work-items/RE-011-evm-wire-json-5b61290
A=research/work-items/RE-011-evm-auth-json-5b64ad0
W=$(mktemp -d work/evm-auth.XXXXXX)
(cd "$A" && sha256sum -c MANIFEST.sha256)
for fmt in compact pretty; do
    for x in a b; do bash "$P/build.sh" "$W/$fmt-2-$x" "$fmt" 2; done
    bash "$A/negative.sh" "$W/$fmt-bad" "$fmt"
done
for x in a b; do
    python3 -B "$A/census.py" "$W" "$x" > "$W/$x.log"
    cmp "$A/offline.log" "$W/$x.log"
done
bash "$A/test.sh" "$W/pretty-2-a"
python3 -m pytest -q tests/test_evm_{block_wrapper,block_writers,reth115_json_22eb100,block_wire_176b890}_115.py
```

For regeneration use --write, then python3 -B "$A/register.py" and
make catalogue. Both yParitX controls leave the function instructions
unchanged and fail key comparison. The checker rejects every omitted
field, unmasked one-bit mutation, shifted and short/long extent. The
Rust tests cover record offsets, empty and populated lists, decimal
width transitions and the maximum byte using synthetic records only.

## Limits

The compact nonce and parity entries differ in size. So do the pretty
U256, address and parity helpers. See offline.log for the measurements.
No credit for dependencies or ancestors. Their transitive calls, dynamic
bindings, vtable identity and final placement remain unresolved. Static
work only, no signing or captured execution. No gate change. Next compare
the MessagePack transaction field under 0x5b63fb0.
