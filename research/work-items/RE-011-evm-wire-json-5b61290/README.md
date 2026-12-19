# RE-011 #3918 | TransactionWire JSON dispatch and quantities

Linux x86-64 artifacts/node/115/hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference a9c635cb0c. Can the same five transaction variants explain
the compact and pretty payloads of the [signed record](../RE-011-evm-json-fields-5b640d0/)?

## Evidence

ELF VAs, exclusive ends. Each window spans a complete .eh_frame FDE
and a full equal-sized post-ThinLTO STT_FUNC. The first two belong to
evm. Six dependency instances are three pairs with identical object
bytes and corresponding destinations. They receive no first-party credit.

| Body | FDE | Raw equal | Equal outside RELA |
|---|---|---:|---:|
| Compact transaction | 0x5b61290..0x5b62269 | 3616/4057 | 3589/3589 |
| Pretty transaction | 0x5b62270..0x5b63b9d | 5848/6445 | 5809/5809 |
| Compact optional u64 | 0x4effcf0..0x4effe57 | 316/359 | 311/311 |
| Compact u64 | 0x4f00310..0x4f0041f | 231/271 | 227/227 |
| Compact u128 | 0x4f00650..0x4f0076b | 243/283 | 239/239 |
| Pretty optional u64 | 0x4effe60..0x4efffc7 | 316/359 | 311/311 |
| Pretty u64 | 0x4f00420..0x4f0052f | 231/271 | 227/227 |
| Pretty u128 | 0x4f00530..0x4f0064b | 243/283 | 239/239 |

0x506a36a jumps to the compact writer. 0x5b641a3 calls the pretty
writer. The table at 0x93e1fc and its neighbor at 0x93e210 each hold
five signed offsets relative to the table base. Each destination is an
instruction boundary and agrees with the corresponding object section
and PC32 addend after subtracting the table index in bytes.

| Discriminant and observed tag | Compact | Pretty |
|---|---|---|
| 0 Legacy | 0x5b612b8 | 0x5b622ab |
| 1 Eip2930 | 0x5b61b71 | 0x5b625ed |
| 2 Eip1559 | 0x5b61652 | 0x5b6244d |
| 3 Eip4844 | 0x5b618aa | 0x5b6251d |
| 4 Eip7702 | 0x5b613c9 | 0x5b6237d |

At 0x5b6137b a zero byte at the payload start bypasses chainId.
0x5b613a0 otherwise calls 0x507add0, which jumps to 0x4effcf0.
The nonce and gasPrice paths use 0x506b3e0 and 0x5076580.
The compact 0x5b66f20 field writer handles to in the first three
variants. The last two pass an address directly to 0x5091f70.
The 0x5b66d40, 0x5b66f60 and 0x5b67d40 wrappers all reference
maxPriorityFeePerGas. The checked keys and wrapper comparisons are
in offline.log and census.json. In the pretty writer five loads of
the memcpy GLOB_DAT slot at 0x64df508 support indentation copies.

The narrower quantity uses one limb, the wider two. The optional
writer branches on a tag and stores 0x6c6c756e for absence. Both
widths use the same six format bytes and the same unwrap Location
at 0x649fc48, ruint/src/support/serde.rs line 48 column 10. The
formatting buffers have size 72 or 136 and alignment 8. census.json
retains the vtable bytes, pointer symbols and target destinations.

## Implementation and comparison

The MIT probe reuses the signed-record harness and reader declarations.
quantities.rs converts primitive values to ruint limbs and models
Create and Call separately. build.sh applies inlining attributes only
in a scratch copy of the licensed ruint 1.21.1 source. It uses
serde_json 1.0.154 to_vec and to_vec_pretty, serde 1.0.229, release
optimization, overflow checks and ThinLTO. The two-unit pretty build
keeps three function pointers live to preserve reference arguments.
Without those references it emitted 6,372 bytes. Three units reproduce
the three quantity instances per format but emit 3,860 and 7,295 bytes
for the parents. This is a set of separate object comparisons.

Two fresh builds per profile agree. bodies.bin concatenates unmodified
compiler bodies. The eight ranges cover 12,328 bytes across five
distinct object bodies. 11,044 bytes agree raw and all 10,952 outside
344 nonoverlapping four-byte PC32, PLT32 and GOTPCREL fields agree.
Zero raw-identical windows. census.json includes the target hex, every
raw difference, operand destination and CFI comparison. No LSDA on
these eight. Each dropped relocation, unmasked byte flip and shifted,
short or long range fails. Changing Legacy to LegacX preserves both
parent bodies but fails literal validation. The independent Rust tests
cover absent, zero and maximum chain IDs, both destinations, limb
carry, maximum u128 and blob field order.

## Reproduce

From the repository root, Linux x86-64, rustc 1.95.0 (LLVM 22.1.2),
Python 3.12, Capstone 5.0.7, pyelftools 0.33 and cached locked crates.

```sh
P=research/work-items/RE-011-evm-wire-json-5b61290
W=$(mktemp -d work/evm-wire.XXXXXX)
(cd "$P" && sha256sum -c MANIFEST.sha256)
for fmt in compact pretty; do
    for units in 2 3; do
        for x in a b; do
            bash "$P/build.sh" "$W/$fmt-$units-$x" "$fmt" "$units"
        done
    done
    bash "$P/build.sh" "$W/$fmt-2-key" "$fmt" 2 renamed
done
for x in a b; do
    python3 -B "$P/census.py" "$W" "$x" > "$W/$x.log"
    cmp "$P/offline.log" "$W/$x.log"
done
bash "$P/test.sh" "$W/pretty-2-a"
python3 -m pytest -q tests/test_evm_{block_wrapper,block_writers,reth115_json_22eb100,block_wire_176b890}_115.py
```

To regenerate from a tree without these rows use --write on census.py,
then python3 -B "$P/register.py" and make catalogue.

## Limits

In the parent profiles the three compact quantity entries measure
387/391/391 against 384 and the pretty optional writer 360 against
359. Several distinct object field symbols reach a shared target
entry. In the quantity profiles reserve measures 127 against 142.
No transitive helper credit. Original source versions, vtable method
equivalence, final symbol folding, dynamic binding, CIE placement and
the component denominator remain open. No captured execution or gate
change. Next test whether shared reference wrappers reproduce all
three compact entries and quantities in one build.
