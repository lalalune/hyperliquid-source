# RE-011 #3918 | Receipt MessagePack writers

Component evm, Linux x86-64 artifacts/node/115/hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 16a103c42a plus the adjacent EVM serialization packets.
Can a single build explain the Receipt callees of [both SystemTx writers](../RE-011-evm-system-mp-5af6460/)?

## Evidence

The two direct calls are 0x5af6550 to 0x5b5e2e0 and 0x5af6987 to
0x5b5dfe0. Both take the present path for the receipt at record+224.
The [earlier field analysis](../evm-family3-four-field-record-115/)
describes the four-field record. The new comparison covers both
complete .eh_frame FDEs. Addresses are ELF VAs, ends exclusive.

| Writer | FDE | Raw equal | Outside RELA | Fields |
|---|---|---:|---:|---:|
| Vec | 0x5b5e2e0..0x5b5e934 | 1516/1620 | 1516/1516 | 26 |
| FallibleWriter | 0x5b5dfe0..0x5b5e2d7 | 668/759 | 667/667 | 23 |

0x5b5e056 reads the tag at +33, 0x5b5e0ea reads the Boolean at
+32 and 0x5b5e15a reads gas at +24. The logs sequence at +0
goes to 0x52da7f0. These offsets agree with a 40-byte Rust Receipt.
The named keys are tx_type, success, cumulative_gas_used and logs.
The two tables at 0x93e1e8 and 0x93e1d4 have five signed offsets
each. Both resolve in order to the Legacy, Eip2930, Eip1559,
Eip4844 and Eip7702 paths. The Vec body references its table
twice. Both references are checked and the table is counted once.

## Implementation and comparison

The 16-unit SystemTx probe gave 872 and 688 bytes for these two
callees. This comparison uses the MIT block harness with its original
Receipt module placement, the [wide quantity profile](../RE-011-evm-rmp-wide-4f00770/)
and ten final codegen units. Both builds give two relocation-qualified
matches, zero raw-identical bodies. bodies.bin holds the complete
post-ThinLTO STT_FUNC bytes. census.json records every difference,
target hex, source and target hashes, CFI, literals and tables.
Only four-byte PC32 and PLT32 fields with addend -4 are excluded.
All are zero in the objects. All 49 decode at instruction boundaries,
with 22 distinct symbol/destination pairs. Numeric LLVM promotion
suffixes are stripped from the report after symbol resolution.
No LSDA, vtable operand or indirect call in these bodies.

## Reproduce

Linux x86-64 repository root, cached locked crates, rustc 1.95.0,
LLVM 22.1.2, ThinLTO, opt-level 3, overflow checks, v0 symbols,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33.

```sh
M=research/work-items/RE-011-evm-rmp-signed-5b63fb0
Q=research/work-items/RE-011-evm-rmp-wide-4f00770
R=research/work-items/RE-011-evm-receipt-mp-5b5e2e0
D=$(mktemp -d work/receipt.XXXXXX)
(cd "$R" && sha256sum -c MANIFEST.sha256)
for x in a b; do
    bash "$M/build.sh" "$D/mp-$x" "$x"
    bash "$Q/build.sh" "$D/mp-$x" "$D/uint-$x"
    bash "$R/build.sh" "$D/uint-$x" "$D/rc-$x"
    bash "$R/test.sh" "$D/uint-$x" "$D/rc-$x"
done
bash "$R/build.sh" "$D/uint-a" "$D/rc-renamed" renamed
for x in a b; do
    python3 -B "$R/census.py" "$D" "$x" > "$D/$x.log"
    cmp "$D/$x.log" "$R/offline.log"
done
```

Regeneration uses census.py with --write, register.py and make
catalogue. Changing success to succesX changes just Vec byte +576.
In the other writer all instructions remain identical and literal
validation fails at 0x93edbc. The comparator rejects shifts,
truncation, extension, each omitted field and unmasked byte flips.
The independent Rust tests check offsets, all five tags, both Boolean
values, empty logs and unsigned marker boundaries including 127,
128, 65536 and u64::MAX. No captured code executed.

## Results and limitations

Marker::to_u8, Vec write_str and finish_grow agree outside fields
as controls. Length, integer, FallibleWriter string, reserve and log
sequence helpers differ in extent as recorded in offline.log.
The caller and callee probes use separate builds. Linked placement,
CIEs, recursive helper identity, nonempty log behavior and component
coverage remain open. No gate change. Next compare the two log
collectors 0x5276290 and 0x52da7f0.
