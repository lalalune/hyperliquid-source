# RE-007 #3920 · MainOrHip3 JSON reader at 0x1e14ba0

The `dex-registry` Hip3 struct variant over `serde_json::de::StrRead`
matches all **7,581 comparable bytes** in the 8,281-byte function.
The other 700 bytes are 175 four-byte object relocations. Placing them
at observed node addresses reproduces the entire function. This packet
proposes one first-party window and requests no progress gate.

The target is Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. The [reviewed inventory](../RE-001-node115-function-owners/dex-registry-inventory.tsv)
and [scope analysis](../RE-007-node115-dex-registry-scope-closure/)
attribute this reader to MainOrHip3. The comparison uses the complete
FDE and a full compiler STT_FUNC at offsets [0, 8281). The source
reference is `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`, with the
[batch 10 harness](../RE-007-node115-dex-registry-identity-batch-10/harness/)
at Git tree `57e91ce9b22f80b660fb485142bc06f693b09b9b`.

## Reproduce

From the repository root with the pinned artifact present, check the
sealed evidence and replay the captured object against #115.

```sh
set -eu
p=research/work-items/RE-007-i3920-main-hip3-single
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
```

For the full object, LLD map, helper and control checks, use Linux x86-64
with Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, rustc 1.95.0
(59807616e, LLVM 22.1.2), Cargo 1.95.0, GCC 13.3.0, GNU ar 2.42 and
the vendored dependencies. Each build writes under a fresh directory.
Cargo uses two jobs, a private Cargo home and locked offline resolution.

```sh
set -eu
p=research/work-items/RE-007-i3920-main-hip3-single
mkdir -p work
d=$(mktemp -d work/hip3-json.XXXXXX)
for run in first second; do
    python3 -B "$p/build.py" "$d/$run"
    python3 -B "$p/build.py" "$d/$run-control" --control
    python3 -B "$p/replay.py" --build "$d/$run" "$d/$run-control" > "$d/$run.log"
    cmp "$p/offline.log" "$d/$run.log"
done
```

Two independent candidate/control pairs on Boat agreed on the saved
[compiler text](bodies.bin), [report](census.json) and [log](offline.log).
With both builds supplied, `--write DIR` exports a fresh report and text
instead of comparing to the saved files. All target and probe executable
analysis was static. No captured program or linked test binary ran.

## Why the allocation path matters

The [earlier negative](../RE-010-dex-hip3-dispatch/) and its
[call bindings](../RE-010-dex-hip3-bindings/) reported the correct
length with 576 differences outside relocation fields. In the control,
the failure block for one 176-byte allocation begins at +0x1bbb.
Node #115 puts it at +0x19df, followed by duplicate-field reports for
`hip3_backstop_liquidator_state` at +0x19f4 and `state` at +0x1a4a.
In the control those reports start at +0x1a35 and +0x19df. Order also
changes the branches into these paths and the exception cleanup pads.

LLVM machine block frequencies put the control allocation failure
behind both duplicate reports. A branch-weight experiment on reduced
LLVM IR suggested changing the relative frequency of the null check.
That exploratory IR supplies no comparison bytes. [build.py](build.py)
compiles ordinary Rust from copied, licensed sources with no IR edits.
In the temporary serde_core 1.0.229 copy, [box.rs](box.rs) routes
deserialized nonzero-sized Box allocations through the global allocator
and marks the allocation error path cold. It moves the decoded value
into the new allocation once. Zero-sized types retain Box::new.
[compile.sh](compile.sh) sets LLVM's likely branch weight in serde_core
alone, leaving the reader's duplicate-field guards at their defaults.

| serde_core weight | Raw | Outside fields | Unplaced text SHA-256 |
| ---: | ---: | ---: | --- |
| 2000 | 7,060/8,281 | 7,005/7,581 | `f10b299f70b83a29e42d436cd3f94d9edd1e34e7343d59b1bc6b99246a45ee63` |
| 1250 | 7,612/8,281 | 7,581/7,581 | `e9744312261a3b30cbabda641f6b66ac1900768e47069c601dba813c928549fc` |

Both builds use the batch 10 MIT derive in `harness/l/src/dex.rs`,
ThinLTO, opt-level 3, overflow checks, 24 alt_state_decode codegen units,
import limit 70, v0 symbols and saved objects. Preserve the Error drop
consumer and the raw slice reader. Adapt the [JSON link probe](../RE-010-dex-hip3-json-link/)
to serde_json 1.0.152, giving the position helper a slice and index
and specializing the two escape routines for SliceRead. Remove the
redundant unreachable assumption after generic memchr 2.8.3 search.
Use tikv-jemallocator 0.6.0 with stats and profiling. The build script
specifies all path remaps, lock edits and temporary source changes.
Upstream licenses remain in the copied trees. The allocator-api2
stand-in is inherited from the harness. These are code generation
hypotheses. The production flags, exact dependencies and path history
remain unknown.

## Calls, data and cleanup

The linked 822-byte dispatcher at `0x2bc2ec0` has 714 raw matches,
710/710 comparable bytes and a PLT32 displacement at +387 to this
reader. FDE `0x10bef28` spans [0x1e14ba0, 0x1e16bf9), CIE `0x103d604`.
The 456-byte LSDA at `0x1d02a0` agrees byte for byte, with 74 call-site
regions and 36 distinct nonzero landing pads. Both 84-byte frame
records, CIE, CFI and LSDA edges pass the [unwind checks](../RE-010-dex-cap-tree/tree.py).
Of 1,449 decoded instructions, paired traversal reaches 1,350 plus 98
direct jumps and leaves one NOP. All labels and field offsets coincide.

The six fields inferred from the derive and object references each
reach the same reader through the map and sequence paths. The last
three have Serde defaults.

| Field | Node reader | Displacement offsets, decimal |
| --- | --- | --- |
| limits | `0x1f17dc0` | 1570, 2466 |
| schema, boxed | `0x1f69af0` | 1997, 2816 |
| state | `0x1e53280` | 1686, 3776 |
| hip3_backstop_liquidator_state | `0x1f4c070` | 1817, 5029 |
| ss, optional | `0x22a7da0` | 1163, 5621 |
| df, fee pairs | `0x1e346f0` | 2145, 5932 |

The 86 direct calls and 32 RIP-relative calls each have one field.
Two more calls at +0x806 and +0x82d use r12, loaded at +0x7e6 from
the memcpy GLOB_DAT slot. The intervening allocation goes through
`0x64df480` to `0x6355830`. At `0x1e153b7`, `0f 84 c2 11 00 00`
takes a null result to `0x1e1657f`, which passes alignment 8 and size
176 to the handler through `0x64df490`. Both schema drops are 351
bytes with identical unplaced text. The regular calls at +3375 and
+4254 select `0x1dab300`, while +8080 and +8263 in cleanup select
`0x2c962c0`. Six sdallocx fields point through `0x64df4a0`. The two
resume calls select the PLT entry at `0x63f0a50`.

## Comparison boundaries

[replay.py](replay.py) checks the 56 PC32, 86 PLT32 and 33 GOTPCREL
fields at their actual offsets. For each it places the observed base
plus the compiler addend minus the field VA. All addends are -4 except
three +12 references into the empty table at `0x6422a30`. The resulting
SHA-256 `14e3c28f407ec35ed12e8a2a5c435a60a0a1086c1d5be287363609d1e6a5b317`
matches the target. This placement uses measured #115 destinations from
the pinned diagnostics. It does not recover the production link map.

Across these 175 fields, 117 refer to code, 46 to 18 constants, 11
to imports and one to the 29-entry signed table at `0x5cfb44`.
The length-minus-two check bounds indices at 28. Every table entry
selects an instruction boundary in the object, probe link and node.
The constants include field names, both missing and duplicate formats,
the 47-byte six-element description, three panic locations including
line and column, the empty table and three function pointers.

The full rebuild checks each linked address against the LLD map and
object definition, including local namesakes. All 40 reached helpers
(including the three function pointers) agree at 24,671/27,098 raw and
24,558/24,558 comparable bytes. The 631 fields use four bytes each,
plus four validated three-byte TLS rewrites and four one-byte
GOTPCRELX rewrites. The two native jemalloc members are checked against
the [prior native placements](../RE-002-node115-jemalloc-source-link/).
The same link verifies 296 inter-helper references, 58 shared data
references and 38 nested imports. The reader's 15 peek_error calls
select the same 102-byte copy, and its StrRead parse_str slot reaches
the 619-byte helper at `0x5c56b60`.

The report preserves field offsets, addends, destinations, raw difference
offsets and source and target digests. Crate hashes, anonymous hashes,
v0 back-references and LLVM suffix numbers are removed from serialized
symbol labels only. The helper FDE at `0x22a7da0` had object-relative
CIE distances 0x5c4 and 0x5b0 in the two builds. Each resolved CIE
and all CFI agree. The report pins the helper target FDE and LSDA
after checking both source unwind records.

Omitting any field or changing entry, cold-path or landing-pad bytes
breaks qualification. Perturbing any displacement or exchanging the
two schema drops survives masking and fails the destination check.
Swapped switch entries and an altered incoming edge also fail.
The control must reproduce the old raw comparison and differing LSDA.

Only the reader is proposed for coverage. The 121 code and 108 data
references from helpers to destinations outside this bounded set,
dynamic import implementations, runtime behavior and whole-image
equivalence remain open here. Next check the outer helper destinations
against their own independently built windows in the same link.
