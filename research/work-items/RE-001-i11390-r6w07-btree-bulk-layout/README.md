# RE-001 / #11390 / #3929: 0x1cf6810 bulk-build layout constraints

Component: foundation / Rust alloc dependency research. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base/reference commit: `9228a69fadf2d3badc918016d2f1c26ffce01662`. Latest fetched main: `c1446297623ca83e9641faea3c001daa96dc109e`; target, provenance and FDE/ELF readers are unchanged between them.
This packet resolves node-array layout constraints for the assigned cluster and
retains unsuccessful independent Rust codegen probes. It claims **no recovered
function, registered comparison, nominal application type, or acceptance gate**.

## Observed target facts

The four members are `0x1cf6810`, `0x1d33ec0`, `0x4ccc300`, and `0x4cf8060`.
Direct `.eh_frame` decoding gives 2,677 bytes each (10,708 total); all four are
fully decoded by Capstone. They are the only target FDEs of this exact length.
An FDE is an unwind range, not independently sufficient proof of a function's
complete CFG. The representative ends at `0x1cf7285`; it includes return,
panic and unwind paths. All addresses here are ELF VAs, not file offsets.
`measurements.json` also supplies file offsets, FDE/LSDA addresses and hashes.

The representative shows the following layout. Names are interpretations of
loads/stores and the independently compiled standard-library objects; offsets,
widths, allocation requests and strides are direct observations.

| Field / property | Observation | Representative evidence VA |
| --- | --- | --- |
| Values | base + 0, 128-byte stride, 11 slots | `0x1cf6ca6` shift by 7; stores through +0x70 |
| Parent pointer | +`0x580`, 8 bytes | `0x1cf6d50`, `0x1cf6db9` |
| Keys | +`0x588`, 8-byte stride, 11 slots | `0x1cf6c9e`, `0x1cf6f20` |
| Parent edge index | +`0x5e0`, 2 bytes | `0x1cf6dc0`, `0x1cf6f98` |
| Length | +`0x5e2`, 2 bytes; capacity check 11 | `0x1cf6c3e`, `0x1cf6c46` |
| Internal edges | +`0x5e8`, 8-byte stride | `0x1cf6858`, `0x1cf6f85` (edge index + 1) |
| Leaf allocation | `0x5e8` = 1,512 bytes | `0x1cf6dde` |
| Internal allocation | `0x648` = 1,608 bytes | `0x1cf6d7b`, `0x1cf6e20` |
| Allocation failure alignment argument | 8 | `0x1cf719b`, `0x1cf71ad` |
| Input pair stride | `0x88` = 136 bytes | `0x1cf6956`, `0x1cf6a0b` |

The arithmetic closes: `11*128 = 0x580`; parent then keys occupy 96
bytes through `0x5e0`; index/length and alignment reach `0x5e8`; twelve
8-byte edges add `0x60` to reach `0x648`. This rules out treating the
136-byte input pair stride as the per-value stride.

There is a qword key equality test at `0x1cf6a75`. Its equal-key path performs
cleanup before continuing to the next item. At `0x1cf6945` a qword iterator
state is compared with 3; at `0x1cf697b` another is compared with 2. Value
storage starts with a qword copied from this state-bearing register. Cleanup
includes a multiply-by-24 path (`0x1cf6a8e` through `0x1cf6a9d`), a separate
multiply-by-32 path (`0x1cf6b44`), and an out-of-line call at `0x1cf6b2b`.
These are constraints on a future niche/drop probe, not a recovered enum or
container definition. Key signedness and the original value type remain unknown.

## Target family comparison

Only external direct branch/call immediates and RIP-relative memory
address displacements are zeroed for clustering: 28 fields / 112 bytes per
member. All mask offsets, unmasked hashes and referenced addresses are retained.
Internal branch displacements, layout constants and opcodes are never masked.
The four normalized bodies are identical; raw equal bytes against the first
member are respectively 2,677, 2,593, 2,576 and 2,589. This is target-to-target
family evidence, **not** source reconstruction or resolved helper/data identity.
No addresses are written into compiler output.

## Object evidence and retained negative results

`probe.rs` is independently authored MIT code calling the installed Rust 1.95.0
standard library. It probes `BTreeMap<u64, V>` collection for four 128-byte
values: plain words, a byte bool niche, a word enum niche, and an owned-buffer
layout. Two public callers per type collect a vector or a chain of vectors.
These are experimental shape candidates, not asserted target types.

The replay compiles an ELF relocatable object and inspects its symbol table,
relocations and instruction bytes. It does not link or execute it. All four
named `bulk_build_from_sorted_iter` object helpers reproduce the observed
`0x580` / `0x588` / `0x5e0` / `0x5e2` / `0x5e8` node offsets. Their lengths are
3,428, 3,059, 2,928 and 3,191 bytes, **all unequal** to 2,677. Full symbol names,
body hashes, raw instruction samples and relocation records are in the JSON.
The empty `export_bindings` list means direct relocations from the exported
wrappers did not bind these helpers; this packet does not map hash suffixes to
nominal probe types or claim complete object call-graph recovery.

The control-flow evidence supports a sorted bulk-build/append-style helper
with duplicate handling and right-edge repair, rather than a simple insert/split
routine. Exact function naming remains an inference because no source body
matches. Target balancing remains out of line at `0x1cf7154`; these object
probes include substantial balancing code inline. Object size alone cannot
resolve the target's inlining and value-drop combination.

Earlier exploratory runs used the same optimization flags without the explicit
LLVM inline threshold. A single caller per type left collection helpers inline;
adding a chain caller exposed three named bulk-build helpers of 3,561, 3,018,
and 3,379 bytes. Adding the word-niche case and setting the exploratory threshold
to 50 gives the four retained results above. The threshold is **not** claimed
as a recovered target build flag. ThinLTO, allocator integration and a full
codegen-unit context have not been reproduced in this packet.

An initial disposable analysis command had an unmatched Python parenthesis;
it produced no target measurements. The first verification attempt then failed
on JSON array versus Python tuple equality. The replay now compares JSON-native
values, and two subsequent compiled inspections passed. No mismatches were
converted to matches or discarded as successful evidence.

## Reproduce and checks

Run from the repository root on the authorized Linux build checkout:

```sh
p=research/work-items/RE-001-i11390-r6w07-btree-bulk-layout
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
```

The default replay verifies the complete target digest, decodes the four FDEs,
checks the equal-length candidate set, rebuilds the object into a temporary
directory within this packet, and compares its measurements to the retained
JSON. It deletes temporary objects automatically. `--record` is the explicit
regeneration mode. One compiler process is used; there are no Cargo dependencies
or network accesses. All tool versions and exact compiler arguments are in the
JSON. Rust is 1.95.0 / LLVM 22.1.2, Capstone 5.0.7, pyelftools 0.33, Python 3.12.3,
and GNU binutils 2.42. No captured binary or generated probe was executed.

`make doctor`, `make verify`, and `make reproduce` passed. Ghidra is unavailable;
it was not used. Verbose logs are under ignored `work/w7-*.log`. The compact
check record and replay stdout are retained here. Full suite and catalogue
validation belong to the coordinator as assigned; they were not run here.

Opcode and value-stride mutations must fail normalized comparison. A shifted
start and a truncated range must fail the raw extent digest. The complete input
SHA check rejects other artifacts before measurement. These are static evidence
integrity controls, not target behavior tests. LSDA bytes, helper identities,
relocation targets, vtables, original value drop semantics, source closure and
whole-ELF equality remain unresolved.

Next bounded question: construct a 128-byte value with the observed word-sized
niche and both cleanup branches, then vary caller multiplicity for the separate
balancing helper in a faithful ThinLTO/allocator context. Keep all unequal
extents as negative results until a complete object and helper closure match.
