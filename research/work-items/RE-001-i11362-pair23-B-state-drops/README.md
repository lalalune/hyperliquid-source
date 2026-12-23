# RE-001 / #11362 / #3929 · Who drops the large state and three fields?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.
The focused owner rows, Rust probe sources and prior comparison inputs also
agree with coordinator base `979e2fa219541d989738686f494d3d5c00d0d557`.
MIT additions in this directory only. No shared ownership or registry edits.

## Answer

[proposed-owners.tsv](proposed-owners.tsv) gives one proposed owner for 11
previously unknown functions (13,269 bytes). All are inferred Rust drop glue,
filed as `sysroot:core` under the convention in
[the owner ledger](../RE-001-node115-function-owners/README.md).
The type held by a field is a separate question from the owner of the
compiler-generated cleanup. The evidence is strongest for the large parent,
for which a Rust comparison now exists. The ten callees are static inferences.

| Role | ELF virtual entry points | Bytes each | Small / large parent offset |
| --- | --- | ---: | --- |
| ExchangeMisc | `302a250`, `3d0daa0`, `3f3cf40` | 415 | `1de8` / `3908` |
| ActionDelayer | `302a3f0`, `3d0dc40`, `3f3d0e0` | 552 | `25a0` / `40c0` |
| CStaking | `302a740`, `3d0df30`, `3f3d430` | 1,902 | `d88` / `d88` |
| Large parent | `3d14c80` | 3,627 | whole `0x42c8` value |
| Large variant payload | `3d0c700` | 1,035 | large `1108` |

All addresses and field offsets in this table are hexadecimal. All 11
`owners.tsv.gz` rows have class unknown and compared 0. The old owner snapshot
reported different callers or unowned callers. The proposed rows leave those
historical observations intact. A separate bounded scan of the current
catalogue (SHA-256 `6f9bde5c78524c3cd3b364d36f8a5bc11c31fc299b3ee4524912f233b2f6b4db`)
found no overlap among 149,098 adjacent numeric start/end pairs. The proposal
does not change the catalogue.

## Evidence

[observations.json](observations.json) preserves all 11 decoded bodies,
their complete raw instruction bytes, .eh_frame records, LSDA table bytes,
branch and slot operands, containing caller extents and SHA-256, input ledger
rows and call-site contexts. The target is a PIE. These are ELF VAs and
.text file offset is VA minus 0x1000. The replay parses all 135,313 actual
FDEs, validates complete decoding and internal direct branch boundaries and
checks external immediate targets against FDE starts or the verified
`_Unwind_Resume` PLT entry at `0x63f0a50`. Every body references that entry,
the sized release slot `0x64df4a0` (RELATIVE to `0x635de30`) and cleanup
panic slot `0x64df4c0` (RELATIVE to `0x1680cab`). Slot roles are inferred
from the independent Rust probe. The scan of .text for E8/E9 to these entries
found 81 instruction-aligned sites in 21 callers. It decodes from each
containing FDE start. Computed transfers, other encodings and interior
targets are outside this count.

Two different decoders for each role both name the exact type in a relocated
pointer/length pair and directly call the corresponding cleanup. The replay
reads the string from the LEA destination through the RELATIVE relocation.
For example, at `0x3105607` the instruction `48 8d 15 12 d4 35 03` points
to `0x6462a20`, naming the 36 bytes at `0x7942da`,
`struct ExchangeMisc with 12 elements`. This decoder calls `0x302a250` at
`0x31076f1` and `0x3107c6f`. The second decoder at `0x400cec0` calls
`0x3f3cf40`. The matching six- and 26-element decoder pairs are
`0x32ab7a0 / 0x4030810` and `0x31db850 / 0x4004910`. The recorded
`typed_parents` section includes all six LEAs, slots, strings and lengths.

Within each three-copy family, every byte outside decoded external rel32
and RIP-relative disp32 fields agrees, and LSDA call-site tables agree.
All field offsets, instructions and destinations are retained separately.
The comparison does not require distinct helper destinations to be equal.
The 415-byte bodies release three 16-byte-stride buffers at +0x10, +0x28
and +0x40, handle a 40-byte-stride or tree field at +0x60, a tree at +0xd0
and a 56-byte-stride or tree field at +0x80. The 552-byte family has three
collection decisions at +0, +0x20 and +0x40. The 1,902-byte family starts
with a field call, then handles the tree at +0x2d8 and the field at +0x2f0
before the +0xd0 and +0xf0 calls. Its LSDA preserves the cleanup sequence.

Each short-state parent at `0x3007980`, `0x3cf1010` and `0x3f22170` calls
each corresponding field cleanup twice. The large parent calls the same
three bodies as the middle parent. A forward control-flow walk from each
parent entry and a separate walk from its LSDA landing pads establish one
normal and one unwind call for each offset. The replay checks the preceding
`lea rdi,[rbp+offset]` on both paths, including the extra pair for +0x1108.
This identifies the middle copies without relying on caller labels.
The [earlier StakingLink packet](../RE-005-i3912-staking-link-tuple-p02/README.md)
reported a possible ExchangeMisc body but conflicting caller labels. The
paired offsets, own cleanup shapes and both type-bearing decoder calls now
explain why the generic Result label alone is unreliable. This does not
settle the defining source module of ActionDelayer.

The box wrapper at `0x3d13b10` calls the large parent, passing the original
pointer, and frees 0x42c8 bytes on both paths. This confirms earlier
[restore-helper observations](../RE-009-node115-abci-restore-drop-helpers/README.md).
The new comparison identifies the larger parent. Its +0x1108 child
`0x3d0c700` calls three destructors on the input, +0x908 and +0x1210. It
then releases buffers including +0x2628 and +0x2640 and visits +0x2698,
+0x2678 and +0x2658, including a cleanup path that resumes unwinding.
The three dynamic calls through `[rax+0x20]` and the child's exact Rust
type remain unresolved. Its role is inferred from its own deallocations,
landing pads and paired replacement in the parent.

## Implementation and comparison

The [existing MIT Rust probe](../RE-002-node115-perpdex-owner-drop/README.md)
had a small `Outer<F13g, Gs>` and larger values in another collection
configuration. [specialization.rs](specialization.rs) instantiates the
missing large `Outer<F13, Gs>` in a temporary source copy. It combines
the large variant payload and the second collection configuration. Rustc
emits the entire drop function. The probe uses layout stand-ins for field
types, explicit external leaf contracts, and the existing allocator model.
There is no inferred Cargo graph or copied node code.

Two isolated builds agree on the entire compiler-generated body, symbol
and all 95 relocation rows in [compiled.json](compiled.json). Of one new
full comparison, 0 bodies are raw-equal, 1 is relocation-only and 0 are
unmatched. The raw equality count is 3,258 / 3,627 bytes. All 3,247 bytes
outside the 95 nonoverlapping four-byte PLT32/GOTPCREL fields match.
The comparison checks each compiler offset, kind, addend (-4), symbol and
target instruction operand. For symbol comparison with the prior records,
only a final numeric `.llvm.N` suffix is ignored. Raw names are saved.
93 destinations agree with the smaller parent at `0x3cf1010`. Offsets
1144 and 3410 instead bind `n115_2ab4180` to `0x3d0c700` in place of
`n115_2ac2800` to `0x3d13650`. Those are precisely the two +0x1108 calls.
With those observed target bindings the entire body agrees. This does not
prove the stand-in helpers or an independent final link. The comparator
rejects one low-bit change per byte, both length changes and the smaller
parent. Unresolved register-based transfers are listed as dynamic.

The early object-only build without link-stage ThinLTO emitted 3,641
bytes at 16 units and different allocator arguments. The one-unit partial
link gave 1,890 bytes. Both were rejected. The 16-unit partial link keeps
the allocator in the optimization pipeline and outputs an ET_REL object,
with external symbols unresolved. An initial symbol comparison also rejected
LLVM's numeric suffix. The revised check preserves the full symbol strings.

## Reproduce and limits

From repository root, with Python 3.12.14, Capstone 5.0.7, pyelftools 0.33
and Rust 1.95.0 with the x86_64-unknown-linux-gnu target and bundled rust-lld.

```sh
P=research/work-items/RE-001-i11362-pair23-B-state-drops
python3 -B "$P/replay.py"
python3 -B "$P/build.py"
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
```

[offline.log](offline.log) records versions, inputs and checks. The replay
uses saved compiler results. The build script runs rustc twice on copies
in temporary directories, with edition 2021, optimization 3, overflow checks,
v0 mangling, one upstream codegen unit and 16 final units with ThinLTO.
Only the build uses rust-lld and only for a relocatable link. The optional
`--record` form regenerates each script's outputs. No node, visor or probe
executable was run. The coordinator supplied shared doctor, verify and
inventory reproduction checks. No hosted CI or full-suite claim is made.

This is partial #11362 evidence. There is no request to change a gate or
denominator. Original module paths, all other unknowns, contested
assignments and a closed per-component function inventory remain open.
Next compare the 1,035-byte +0x1108 leaf and its dynamic callback targets
against independent Rust before promoting those helper contracts.
