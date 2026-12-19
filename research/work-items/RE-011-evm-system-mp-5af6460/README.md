# RE-011 #3918 | SystemTx MessagePack writers

Component evm. Linux x86-64 artifacts/node/115/hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 16a103c42a with the adjacent [payload](../RE-011-evm-eip2930-5b5faa0/)
and [transaction field](../RE-011-evm-rmp-signed-5b63fb0/) packets.
Can the same transaction enum explain both SystemTx writers left open
by the [block writers](../RE-011-node115-evm-block-writers/)?

## Evidence

Complete .eh_frame FDEs at ELF virtual addresses, exclusive ends.
The caller 0x527d2d0 calls 0x5af6860 at 0x527d38f, 0x527d3d9 and
0x527d4fd, and 0x5af6460 at 0x527d52b. It advances the record pointer
by 288 at 0x527d3ec and 0x527d553. Both callees pass the record base
and the key tx at 0x93ea79 into their respective serialize_field
functions. The Vec call at 0x5af64c2 reaches 0x5b69bb0 and the
FallibleWriter call at 0x5af68ed reaches 0x5b6c070. In this build
both field bodies also agree outside their relocations.

The map flag is read at serializer+27 or +11, respectively. The Vec
body emits 0x83 or 0x93 for three entries. It writes receipt with
overlapping stores at 0x5af650b and 0x5af6513, then from at 0x5af658e.
The other body references those strings at 0x93ea7b and 0x459f2c.
Both treat the high-bit-only word at record+224 as an absent receipt
and check byte +264 before passing +265 as the source address.
These accesses support a transaction enum followed by an optional
receipt and optional address. The source layout checks and synthetic
named and positional fixtures cover both absent and present fields.

## Implementation and comparison

system.patch adapts the MIT block harness in a build copy. Using
TransactionWire in the original SystemTx module produced 806 and
941 bytes with 16 codegen units. The key and enum writer were
separate operations. Placing the record with TransactionWire and its
other field users restores both outlined serialize_field calls.
Eight units gave a 503-byte Vec candidate. Sixteen units reproduce
both rows together across two builds.

| Writer | FDE | Raw equal | Outside RELA | Fields |
|---|---|---:|---:|---:|
| Vec | 0x5af6460..0x5af670c | 642/684 | 640/640 | 11 |
| FallibleWriter | 0x5af6860..0x5af6ba8 | 786/840 | 784/784 | 14 |

Two relocation-qualified bodies and zero raw-identical bodies.
bodies.bin contains the complete post-ThinLTO STT_FUNC sections.
census.json retains target hex, hashes, raw differences, CFI and
each four-byte PC32 or PLT32 field (zero placeholder, addend -4).
All 25 operands end at decoded instruction boundaries and give
14 distinct symbol/destination pairs. Terminal LLVM numeric promotion
suffixes are stripped from the report after resolution. No LSDA,
indirect call or vtable operand in either body.

## Reproduce

Linux x86-64 repository root with cached locked dependencies. rustc
1.95.0, LLVM 22.1.2, release ThinLTO, overflow checks, v0 mangling,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. Only the independent
test harness executes. Static reads of #115 only.

```sh
M=research/work-items/RE-011-evm-rmp-signed-5b63fb0
S=research/work-items/RE-011-evm-system-mp-5af6460
D=$(mktemp -d work/system.XXXXXX)
(cd "$S" && sha256sum -c MANIFEST.sha256)
for x in a b; do
    bash "$M/build.sh" "$D/mp-$x" "$x"
    bash "$S/build.sh" "$D/mp-$x" "$D/st-$x"
    bash "$S/test.sh" "$D/mp-$x" "$D/st-$x"
done
bash "$S/build.sh" "$D/mp-a" "$D/st-renamed" renamed
for x in a b; do
    python3 -B "$S/census.py" "$D" "$x" > "$D/$x.log"
    cmp "$D/$x.log" "$S/offline.log"
done
```

Regeneration uses census.py with --write, then register.py and
make catalogue. offline.log records a changed receipt key. The Vec
immediate changes only at +178. The other body remains identical
and the data check rejects receipX. Shifted, short, long, omitted
field and unmasked single-byte controls are rejected.

## Results and limitations

The two FixedBytes writers, reserve, finish_grow and both enum fields
agree outside fields as controls only. The receipt helpers at
0x5b5e2e0 and 0x5b5dfe0 differ in extent (872/1620 and 688/759).
Map length, array length and write_str also differ in this build.
No helper credit, recursive data closure, CIE placement, linked
identity or whole-component denominator is claimed. No gate change.
Next check which receipt fields account for the Vec size difference.
