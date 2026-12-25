# RE-001 #11362 · Three flags of the recursive L4 writer

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f4af5154f1e7fc39546b618643d5faa43337e084. Only this directory.
Proposed owner for historical unknown 0x260fb40 is foundation,
MessagePack bool field in info-api context. Exact crate attribution
remains inferred. The probe is an independent field implementation.
Controller candidate is extent-mismatch only, 130 target and 129 source
bytes. No aligned credit or gate change.

## Evidence

FDE 0xd2ef34 spans ELF VA [0x260fb40,0x260fbc2). All .text E8/E9 hits
are calls from 0x25ddf30. The compiled projection has three matching
key relocations and calls the same local flag symbol for each.

| Call VA | Record offset | Key VA | Bytes as UTF-8 |
|---|---:|---|---|
| 0x25de1eb | 145 | 0x5f1847 | isTrigger |
| 0x25de257 | 146 | 0x5f1859 | isPositionTpsl |
| 0x25de280 | 147 | 0x5f15da | reduceOnly |

The field tests writer byte 27, skipping write_str if zero. At capacity
it reserves one byte before conversion. It appends one marker, increments
length and returns 0x8000000000000004. Only valid Rust bool inputs
are covered. The writer's three opaque bytes and enclosing type remain
unresolved. Text file offsets are VA minus 4096, key offsets equal VA.

## Reproduce

From the root with the offline Cargo cache, Rust/Cargo 1.95.0 on Linux
x86-64, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. Static only.
The build uses the same lock and allocator as direct-order-scalars,
one codegen unit here and two in the sibling. No vendor edits.

    set -eu
    d=research/work-items/RE-001-node115-function-owners
    p=$d/direct-order-flags
    bash "$p/build.sh" work/fl11362n negative
    for i in e f; do
        bash "$p/build.sh" work/fl11362$i
        bash "$d/direct-order-scalars/build.sh" work/sc11362$i
        python3 -B "$p/replay.py" work/fl11362$i work/sc11362$i work/fl11362n > work/fl11362$i/result
        cmp work/fl11362$i/result "$p/offline.log"
    done

## Implementation and comparison

The first serde probe in direct-order-scalars produced 121 bytes with
an outlined write_marker. This MIT probe exposes the conversion directly.
Both builds agree. Full bodies and hashes appear in offline.log.
Every instruction outside the two conversion instructions agrees byte
for byte or has a checked branch destination by instruction index or
a checked direct call by symbol. Source PLT32 fields +32/+53/+119
correspond to target operands +32/+54/+120. No bytes padded or removed.

At +45 Rust zero-extends BPL before OR with sign-extended 0xc2.
The target ORs BPL first and zero-extends afterward. EDI differs, but
the conversion at 0x25eab50 checks only its low byte for [0xc0,0xe0)
and immediately returns it in AL. Only AL is stored. Inverting the bool
changes OR to XOR with 0xc3 and reverses both results.

| Existing helper VA | Raw | Placed | Source build |
|---|---:|---:|---|
| Marker::to_u8 0x25eab50 | 78/78 | 78/78 | flags |
| write_str 0x25e8bf0 | 614/650 | 650/650 | scalars |
| reserve 0x231e050 | 130/142 | 142/142 | scalars |

Only logged PLT32 and GOTPCREL fields use destination or slot minus
field VA minus four. The string copy slot resolves to memcpy via
GLOB_DAT. Reserve bindings follow direct-children. All 870 one-bit
helper corruptions fail. The flags build's string writer is 439 bytes.
These are separate comparisons across builds, with no new helper
coverage or claim of single-image identity. Next compare the parent
writer with all three record offsets and the timestamp constrained.
