# RE-008 #3928: unregister removal-to-copy closure and owned payloads

Component: staking, validator unregister only. Target Linux x86-64 hl-node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `e1809c5c0c0feef690aaab3cecda7ae7914f8964` (coordinator/w14).
No target execution or networking. New work is MIT; Rust alloc/core retain
upstream licenses. No shared source, registry or gate changes.

## Bounded gap and overlap

The lifecycle-std-callees packet already matches both removal entries. Its
source contains an unlinked allocator ABI stand-in and two unrelated drops;
it neither follows the emitted wrap-copy definitions nor runs owned removal
fixtures. Foundation Wave 20 already registers the two wrap-copy bodies from
other layout representatives. These four prior windows are retained exactly
in focused-records.json; no new byte coverage is claimed.

This packet builds the actual two removal-to-copy pairs together and verifies
every field of their code relocations. It supplies executable owned-row tests
for precisely those entry functions, removing the comparison-only allocator
and unrelated drops. Row shapes and entry functions are reused from the prior
MIT candidate, without changing their behavior; the ownership test driver and
standalone comparison replay are new. No previous source file is modified.
The scope is separate from the queued epoch-dual-edge packet and from shared
alt-chain code. Inspected staking implementation paths/dependencies in
research/components.json, relevant packets and the four catalogue records.
Seed-candidates has no inferred address seeds. Existing sources are
packet-pinned, so the candidate lives entirely in this new directory.

## Reproduce

From repository root, offline on Linux x86-64 with rustc 1.95.0, Python 3,
Capstone and pyelftools:

```sh
python3 -B research/work-items/RE-008-i3928-staking-rebuild-remove-ownership/replay.py
(cd research/work-items/RE-008-i3928-staking-rebuild-remove-ownership && sha256sum -c MANIFEST.sha256)
```

No required arguments. Replay authenticates the full captured target and the
precise inputs.json dependencies. It imports only tools/fde_extents.py and
tools/elf_index.py from the repository; both are individually pinned. It
compiles the candidate twice, checks identical comparison records, and runs
only newly compiled Rust tests. No Cargo, registry, new crate or source-path
remapping is involved. All temporary builds and current output go under
ignored work/w36-remove-ownership. The development-only --record option
regenerates retained output; ordinary replay verifies it. Two additional
isolated replay roots contain only this packet, the two parser sources and
the authenticated target; validation.txt records their commands/results.

## Original evidence and complete comparisons

All coordinates are ELF VAs, half-open. Each complete target FDE extent agrees
with a complete compiler STT_FUNC section. All instructions decode and all
direct internal jumps land on instruction boundaries. Original compact
call/data/jump excerpts are original.tsv. Full unmodified compiler bytes,
FDE records, internal CFG edges, hashes and actual relocations are retained
in comparison.json. No hand-written machine code, byte patching, trimming,
linker placement or fabricated original type names.

| Original complete FDE | Role | Nonrelocation equality | Relocation fields |
| --- | --- | ---: | ---: |
| 0x4562190..0x456226a | 48-byte row remove | 214/214 | 1 |
| 0x4562050..0x4562184 | 112-byte row remove | 304/304 | 1 |
| 0x4575f60..0x4576256 | actual 48-byte wrap-copy | 722/722 | 9 |
| 0x4577ce0..0x4577f16 | actual 112-byte wrap-copy | 530/530 | 9 |

The unregister FDE 0x3c3d480..0x3c3f412 is decoded from its beginning to
validate incoming calls at 0x3c3e5d7 and 0x3c3e2b9. Both removal entries'
R_X86_64_PLT32/-4 section references resolve to their own compiled wrap-copy
STT_FUNC definitions. The target calls resolve to the corresponding table
rows. All eighteen wrap-copy R_X86_64_GOTPCREL/-4 fields select 0x64df568;
its actual R_X86_64_GLOB_DAT dynamic relocation names memmove. This closes
code references to the import boundary, not the runtime import implementation.
Masks cover exactly the twenty four-byte relocation fields: 80/1850 bytes.
All 1770 remaining bytes match. Raw equality counts remain in the records.

## Boundary and negative controls

Each build passes 58,969 paired removals (43,464 wrapped). Capacities 0..16
exercise every head, length and index, including one and two past the end and
usize::MAX. Capacities 31/32/33/63/64/65 exercise every head, selected empty,
singleton, half-full, nearly-full and full lengths, and all indices. Both
shorter-side shifts, seam crossings and middle ties arise naturally. A linear
Vec of original logical identifiers supplies survivor/removed expectations.
Every semantic field is checked, including bool, key bytes, auxiliary words,
String and Option<String>, and all surviving allocation pointers must remain
unchanged. Fixtures are synthetic, not captured user data.

A System allocator audit watches the removed row's two possible allocation
pointers. Removal must perform zero frees; dropping its result frees each
watched allocation exactly once: 73,352 audited allocations per build.
The watch is cleared before subsequent allocator reuse. Survivors are then
normally dropped. This does not claim exhaustive allocator/unwind validation.

The actual comparator rejects 1770 individual nonrelocation byte changes,
20 redirected original operands, 20 wrong object addends, and 20 wrong symbol
bindings (1830 controls). No whole-file hash gate substitutes for these checks.
Two compiled source mutations (always remove index zero, unordered back-swap
removal) fail the sequence tests with exit 101. Replacing the bool niche by u8
is separately compiled and rejected by the complete function comparator.
Original outputs are preserved as JSON strings in offline.log (including trailing whitespace); no failed experiment is relabeled a success.

## Results, assumptions and remaining gaps

make doctor verify passed; precise verification is in validation.txt. No
inventory/literal analysis changed or was interpreted, so make reproduce was
not applicable. Full-suite/catalogue checks remain with the coordinator.

Assume valid owned VecDeque values, ordinary allocator success and standard
memmove semantics. Row types remain layout-equivalent representatives; actual
node types and unobserved fields are unknown. Tests use the host System
allocator rather than the captured jemalloc. Native malformed pointers,
allocation failure, runtime symbol binding, full CFI/LSDA equivalence,
outer unregister control flow and whole-node identity remain unproved.
The measured functions themselves perform no allocation; removal transfers
row ownership. No new coverage, gate or full-function business ownership
claim is requested beyond the validated unregister caller edges. Next close
the outer unregister mutation's selected-row layout and follow-up writes
against these source-built removal entries.
