# RE-009 #3910 · Two shared signed-transaction destructors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `a0f078a4c5e002326e0258e0bcdb8ca86e56c232`. Static only. No captured
program or reconstructed probe was run. All addresses are ELF virtual addresses.

## Result

**1,496/1,496 raw bytes agree** in two existing windows. The improvement
over the previous registered sources is 172 raw bytes and 248 fewer masked
bytes. The same 62 fields pass the unchanged Storage reference checker.
Both ranges retain EVM ownership and the rust-core dependency. This adds
no ranges, first-party credit, data claims or completion gates.

| Complete FDE, exclusive end | Unlinked raw | Outside 31 RELAs | Previous raw | Predicted raw | Gain |
|---|---:|---:|---:|---:|---:|
| `0x3d85960..0x3d85c4c` | 628 | 624/624 | 628 | 748 | 120 |
| `0x5b11010..0x5b112fc` | 648 | 624/624 | 696 | 748 | 52 |

[Storage callers](storage.tsv) include eleven full FDEs matching
the compiled [archive block destructors](../RE-009-i3910-value-drops/objects.json).
Five point to the first address and six to the second, each at call fields
+49 and +353. The 22 decoded direct calls agree with the Storage integration
edge list. The exterior scan finds 99 and 71 references from 47 and 33
indexed functions respectively, including other users. It checks E8/E9,
RIP-relative LEA and indirect branch encodings within indexed FDEs. This is
static reference evidence and does not establish dynamic reachability.

## Rust model

The [old context build](../RE-011-evm-context-seq-2fae280/README.md)
emitted this 748-byte function but produced 175 bytes for a 182-byte
EIP-7702 helper. [build.sh](build.sh) reruns the existing MIT
[Foundation split experiment](../RE-001-node115-foundation-mempool-sequence-drop/build.sh)
at one job with a private offline Cargo cache populated only from locked
archives. Its per-element conversion moves from a 128-byte wire record to a
136-byte in-memory authorization. No inference about
original conversion timing follows from this match.

[objects.py](objects.py) consumes the unlinked ELF objects alone.
It requires an entire TransactionSigned STT_FUNC, its four incoming switch
labels, all 31 RELAs with addend −4, both payload symbols, the two
cross-codegen-unit Vec cleanup sites, CIE, FDE and exception table.
The [compiler body](objects.json) has SHA-256
`deecbf2d95a8fe85470c80223b130075daba46c9387c83e04e849a036ab6c5ec`
in both models. The 178-byte EIP-4844 and 182-byte EIP-7702 payloads
match outside three direct allocator-slot references each. The allocator
slots themselves are checked. A payload's final indirect drop remains
dynamic. The placement resolves the dispatcher's direct operands and
does not assert an original source spelling or complete model equivalence.

## Withheld inputs and placements

[outside.py](outside.py) redacts the two 748-byte bodies with alignment
padding, two search rows, both FDEs and both LSDAs before prediction.
An exterior FDE end identifies each row to skip, and gaps between
unmeasured records identify the FDE and LSDA addresses. Two runs use
0x55 and 0xcc. Neither the previous census nor a registered linked operand
is a prediction input. [predict.py](predict.py) searches all exterior
FDEs for the independently compiled shapes.

| Root | Caller witness | 4844 | 7702 | Once diagnostic | Location | Switch |
|---|---|---|---|---|---|---|
| `0x3d85960` | `0x3da0cd0` → `0x3d87c80` | `0x3d93690` | `0x3d93750` | `0x7be329` | `0x647a7d0` | `0x7bda20` |
| `0x5b11010` | `0x5ae6250` | `0x5b23ca0` | `0x5b23d60` | `0x93ed6f` | `0x64bcbc0` | `0x93d368` |

1. The payload shapes have 15 and nine matches. There are 36 occurrences
   each of the Once-state message and futex.rs line 91 column 18 Location.
   Thirteen exterior functions use both payload shapes and both diagnostic
   references, yielding eight distinct address tuples.
2. The [signed block-vector clone](../RE-011-evm-block-vectors-3da0cd0/README.md)
   at `0x3da0cd0` calls the 194-byte vector drop at `0x3da2019`.
   Its normal and cleanup calls agree on `0x3d85960`. At `0x5ae6250`
   the three call sites `0x5ae6fa7`, `0x5ae7736` and `0x5ae78d7`
   identify `0x5b11010` directly. These paths each leave a single tuple.
3. Each compiler switch has four relative entries pointing into local
   offsets 41, 267, 83 and 235. The unique aligned read-only table for
   each root is established by incoming references, without its LEA.
   Separately, the first matching diagnostic after that table and the
   same-ordinal Location select one of the eight exterior tuples. This
   agrees with both caller paths. The ordering rule has 273 paired
   exterior LEAs across all 36 constants and works for the two additional
   748-byte dispatchers at `0x29e3f40` and `0x4354cc0`. The two checks
   share the exterior tuples. They do not require nearest-code selection.
4. Unique runtime signatures and their RELATIVE slots identify
   `_rjem_sdallocx`, `panic_fmt`, `panic_in_cleanup` and the CIE
   personality. The PLT stub and JUMP_SLOT identify `_Unwind_Resume`.
   [prediction.json](prediction.json) records all choices, field
   displacements, routes and predicted bodies. The contiguous unmasked
   [source](placed.bin) follows the order in [previous.json](previous.json).
5. The independently placed index, FDE and LSDA bytes agree over 16, 136
   and 184 bytes respectively. Each LSDA has 14 call-site entries.
   The same 32-byte CIE agrees after binding its personality pointer.
   None of these metadata intervals is proposed for registration.

## Comparisons and controls

[references.py](references.py) and [replay.py](replay.py) open the measured
functions after placement. Omitting the actual core object leaves 22
unresolved panic references in [without-core.json](without-core.json).
Including it from the same ThinLTO build gives [records.json](records.json)
with 26 code, 12 data, two table, ten symbol and 12 location fields.
The checker also places both whole functions identically to the prediction.
[Comparison](comparison.json) preserves the old copy's 16 previously
adjusted fields. The prior 175-byte helper remains a rejected control.

[Controls](controls.json) cover 95 alternative assignments per function,
including every competing payload, message and Location and the other
three switch tables. They also reject 11,968 single-bit mutations,
336 changed metadata bytes, eight changed switch words, 62 altered
references, shifted starts, truncation and crossed copies.

[proposal.py](proposal.py) emits two same-ID replacements with complete
prior candidates. The `0x3d85960` row stays in `dep-rust-core-02.json`.
The `0x5b11010` row stays in `exact-copies.json`, preserving the original
RE-001 strict record at index 269. [policy.py](policy.py) applies the
existing RE-001 refresh checks to an in-memory strict-shard overlay and
checks the prior source and identity of the original core entry. These
tools write no registry.

## Reproduction

Run from the repository root with pyelftools, Capstone and node #115.
The optional rebuild requires Linux x86-64, Python 3.11 or newer, the
cached locked archives and rustc 1.95.0. Cargo uses ThinLTO, overflow
checks, saved compiler temporaries and the original no-output linker.

```sh
p=research/work-items/RE-009-i3910-context35
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
nice -n17 bash "$p/replay.sh" --rebuild
python3 -B "$p/proposal.py" > /tmp/context35-proposal.json
```

See [build.log](build.log), [objects.log](objects.log),
[references.log](references.log), [policy.log](policy.log) and
[offline.log](offline.log). The build ran on Linux. The ordinary
reference checks consumed the three post-ThinLTO objects
identified by [artifacts.sha256](artifacts.sha256). The default replay
uses the recorded compiler sections and reruns the disjoint prediction,
negative controls and comparisons.
Two separate clean build directories yielded byte-identical
`objects.json`, `prediction.json`, `records.json` and
`without-core.json`. [repeat.log](repeat.log) preserves one stricter
failure. The whole CGU 09 object did not reproduce its first digest.
[compare_objects.py](compare_objects.py) compared its 4,236 section
contents and the symbol definitions by index. Changes are confined to
`.strtab` and `.symtab`, with 15 numeric LLVM suffix changes. The other
two complete files are identical. See [repeat-diagnosis.log](repeat-diagnosis.log),
[repeat-artifacts.sha256](repeat-artifacts.sha256) and
[repeated-results.log](repeated-results.log). The two full ELF object
sets were temporary build outputs. Rechecking that distinction requires
two builds with the three named object files retained in separate
directories and `python3 -B "$p/compare_objects.py" DIR1 DIR2`. No body
or relocation-array normalization was needed for the repeat.
