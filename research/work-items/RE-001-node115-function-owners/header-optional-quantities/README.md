# RE-001 #11362 · Header optional quantities and the Legacy edge

EVM / foundation, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base acfbcad1c2be4fd8e89034cbe6b57f96a8541a33. Only this directory.
Addresses are ELF VAs. Static analysis only.

## Evidence

The historical table gives two serde_core leads via twins, and one
rmp_serde masked twin. The two generic catalogue labels mention
dex-registry. A complete .text E8/E9 scan finds exactly nine rel32
references to these four entries and their shared writer. Each is an
instruction in a decoded .eh_frame range. All four wrappers have just
one such caller, Alloy Header at 0x22daf00. The writer also has an
inline caller at 0x2331ca0 in the Legacy transaction FDE 0x2331bf0.
Indirect references and alternate instruction streams remain open.

| Header offset | Call | Wrapper | Key VA | Literal | Raw / placed bytes |
|---|---|---|---|---|---|
| 0 | 0x22db236 | 0x233a610 | 0x5eaabb | baseFeePerGas | 82 / 92 |
| 16 | 0x22db283 | 0x233a5b0 | 0x5eaad7 | blobGasUsed | 82 / 92 |
| 32 | 0x22db2a2 | 0x233acc0 | 0x5eaae2 | excessBlobGas | 82 / 92 |
| 48 | 0x22db34a | 0x2339fb0 | 0x5eab23 | slotNumber | 82 / 92 |

Each zero qword skips its whole field. Otherwise RDX carries the
tested address. A nonzero serializer byte +11 enables key output via
0x25e8750. RAX unequal to 2 returns the key error without writing
the value. Each successful tail moves the pointer to RSI. At 0x2967a00
the low dword equal to one selects the payload qword at +8 for
0x29fe9c0. Thus on stable valid 0/1 inputs the 0xc0 nil store in the
other arm is unreachable through these four Header edges. The caller
tests 0x8000000000000004 and diverts failures to 0x22db394.

## Comparison and controller candidates

Use rmp_serde Compound::serialize_field for all four wrappers and
alloy_serde quantity::opt::serialize for 0x2967a00 (233 / 244).
Refine the two generic twins and strengthen the blobGasUsed lead.
Archived Rust extracts from RE-002-node115-deps-wave-alloy-serde,
all64 and all8, upstream licensing unchanged. The 13-byte keys share
one source offset. For blobGasUsed the 11-byte candidate comes from
the record for 0x4e0f510. Key and helper destinations are checked
target bindings. The extracts alone do not identify original constants
or a unique monomorphization.

Zero raw-exact bodies, five placed, zero unmatched. 561/612 raw bytes,
612/612 after S-4-P at four PC32 keys and eleven PLT32 branches.
No masks. All 612 single-bit changes, 15 shifted bindings and two
equal-length key swaps rejected. offline.log retains bytes, hashes,
FDEs, source coordinates and bindings. No new build, single linked
graph, complete helper/data identity, additive coverage or gate.
Next check the binary and formatted paths inside 0x29fe9c0.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33. No target execution.

    d=research/work-items/RE-001-node115-function-owners/header-optional-quantities
    python3 -B "$d/replay.py" >work/opt11362 && cmp work/opt11362 "$d/offline.log"
