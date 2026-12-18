# RE-005 #3929: executable calendar payload in the counted deque writer

Component: serialization. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source revision and tools are in `provenance.json`. No gate or registry changes.

## New result and selection

The existing `RE-005-node115-serialization-upstream-seq-varint` packet matches
`0x5826990` with a **deliberately incorrect date stand-in**: `d * 86400 + s`.
It proves an outer call interface, not executable composition. This packet
replaces that stand-in with the complete packed-calendar projection and tests
the counted deque with real bytes, including wrapped storage and failed writes.
The caller's earlier byte correspondence is not new coverage credit.

Selection checked that packet, the caller-frontier census, size-frontier and
state-option packets, seed catalogue (no inferred seeds), component ownership,
and existing packed-time recovery. The old peer-map scalar work and reserved
`0x3eca790`/margin-tiers files are untouched. This is a new helper-composition
qualification, not another claim to discover the already documented date formula.

`wire.rs` is MIT reconstruction code; its shifted-cycle arithmetic adapts the
repository's MIT `src/node115-certificate-caller/src/packed_time.rs`. It is
integrated into a temporary copy of the existing licensed bincode 2.0.1 harness.
Its original fork patches and surrounding build context remain explicit. No
proprietary source, target bytes, new top-level crate or dependency is introduced.
The unrelated harness types are build context; no cryptographic operation runs.

## Target observations and ownership

All addresses are original ELF VAs. The replay parses authenticated `.eh_frame`
FDEs and Capstone-decodes every byte of six complete bodies, checking local CFG
branch boundaries. `5826990.asm` and `4eca830.asm` retain the complete focused
raw instruction exports; `results.json` retains all six FDE hashes and edges.
The FDE caller `0x4e09fe0..0x4e0a1f6` has a decoded incoming call at `0x4e0a149`.

The 385-byte deque writer at `0x5826990..0x5826b11` reads count at +24,
writes it through u64 varint `0x5822910`, and visits both physical slices in
logical order with 32-byte rows. Each row writes the first 20 bytes directly,
then calls the packed-time encoder at row+20. Its inline 20-byte write reserves
through `0x5963a10` when needed. The two fallible encoder returns are tested
against success discriminant 8; failure skips later rows. The type is a generic
container monomorphization, not established first-party source ownership.

The complete time writer `0x4eca830..0x4eca952` extracts signed year, nine-bit
ordinal, unsigned seconds-of-day and fractional word from the three words.
It ignores the low date flag nibble. BCE years are shifted by Gregorian
400-year cycles before computing days relative to 719163, then seconds relative
to the epoch. It zigzag-encodes seconds through `0x5822910`, then writes the
fraction through `0x5821f30`, propagating the first error. Native calendar values
are assumed constructed: this function contains no calendar-validation branch.
The tests include fraction values outside conventional civil-time ranges to
check scalar pass-through, not to claim that constructors accept them.

## Compiler comparison and closure limits

Two fresh sequential builds use pinned rustc 1.95.0, edition 2021, opt-level 3,
ThinLTO, eight codegen units, checked overflow, and the inherited linker options
`--emit-relocs --no-relax`. Build flags remain in the referenced harness.
Cargo is offline/locked, uses an empty temporary Cargo home, and has two jobs.
Only authored host test programs execute. The captured ELF is parsed only.

- **Deque: 385 versus 385 bytes; 373/373 bytes equal outside three actual
  four-byte call relocations; 376/385 raw bytes equal. Raw identity is false.**
  Its source calls resolve to the real u64 writer, the newly functional `Dt`
  encoder, and reserve helper in the same built ELF. Their roles correspond to
  target `0x5822910`, `0x4eca830`, and `0x5963a10`, respectively.
- **Calendar helper: 833 versus 290 bytes, extent mismatch.** The source build
  inlines the u64 writer and calls the u32 varint directly, while the target
  calls an outlined u64 writer and u32 encoder. All actual source calls and
  relocation symbols/types/addends are retained. There is no aligned-byte
  metric or normalization for this unequal-size pair.

Both `.hex` files contain unmodified full compiler output. No bytes are patched,
placed, truncated or transplanted. All relocation fields are recorded, including
those of the unmatched helper. The deque byte comparator masks only its three
rel32 operands; the separate destination checks bind all three calls. The
calendar helper is selected by the actual source deque call destination, not by
choosing a similarly sized SizeWriter instance.

This establishes executable wire composition and caller correspondence, not
machine-code helper closure. The allocator, native result layout, unwind/data
placement, native object validity and whole-node integration remain unqualified.
The inherited encoder's leading Option field is a native-layout stand-in.
Allocation refusal in the actual target is not tested; custom sink errors test
first-error propagation of the authored generic encoder. There is no claim of
captured behavior from self-derived host tests.

## Replay and validation

From repository root:

```sh
make doctor > work/worker4-doctor.log 2>&1
make verify > work/worker4-verify.log 2>&1
make reproduce > work/worker4-reproduce.log 2>&1
python3 -B research/work-items/RE-005-i3929-serialization-rebuild-dated-deque/replay.py
(cd research/work-items/RE-005-i3929-serialization-rebuild-dated-deque && sha256sum -c MANIFEST.sha256)
git diff --check
```

No-argument replay compares retained outputs and writes temporary builds only
under `work/i3929-dated-deque`. `--record` explicitly regenerates packet outputs.
Dependencies are existing committed MIT/upstream harnesses; their manifest
identities are pinned in provenance. Python needs Capstone and pyelftools.

The independent fixture oracle uses Euclidean Gregorian year division instead
of the implementation's shifted-cycle algorithm. Debug and release each pass
**2,247 fixtures, 25,537 injected-write controls and 1,126 wrapped cases**. Fixtures
cover negative years and year zero, Gregorian century/leap boundaries, valid
year-range endpoints, ignored flags, signed seconds, fraction varint thresholds,
empty/count thresholds through 65,536, retained destination prefix, and real
Vec output. Every failing sink write is checked for retained prefix and no
subsequent call; the untriggered failure index also must succeed.

Eight separately compiled mutants are rejected: the original arithmetic stand-in, missing century correction,
wrong epoch, omitted fraction, unsigned seconds, omitted count, ignored row
error, and reversed row order. Static comparison rejects all **373** single-byte
corruptions outside masks and all **three** altered masked call operands.
`offline.log` retains replay outcomes. The first staged diff check rejected
two trailing spaces in instruction exports; the exporter was corrected and
replay/manifest/staged diff checks were repeated. Doctor, verify, reproduce, manifest and
diff checks pass; full suite/catalogue remain coordinator-owned.

Next: obtain the outlined complete calendar helper in this same functional
composition, retaining these boundary controls, then qualify allocator and
unwind/link placement. No full-function identity or component gate is advanced.
