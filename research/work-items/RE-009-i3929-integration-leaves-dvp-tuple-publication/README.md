# RE-009 #3929: decoded DVP tuple publication preserves root inputs

Component storage / abci. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `d448906aa8ddf1433cf75a57e8d4757c278f0a54`. Static observations and
independently authored MIT Rust. No target execution, gate or format changes.

## New result

The previous event-field follow-up stopped at the collection reader's check
of decoded payload +0x38. This packet resolves its successful two-element
array path through temporary tuple storage and reserved-capacity deque insertion.
All 64 bytes of the decoded payload arrive unchanged at record +0x10. In
particular, the checked event byte arrives at record +0x48, consumed by the
previously established root leaf `[8,2,0,1,2,0]`. Appending uses the logical
back of the deque, so this path introduces no sorting or event regrouping.

The complete 80-byte publication mapping is:

| Record bytes | Origin |
| --- | --- |
| 0..12 | The first tuple element's decoded 12-byte Time storage |
| 12..16 | Incidental copies of payload bytes 0..4 (tuple padding) |
| 16..80 | All 64 decoded payload bytes, in original order |

The padding copy is an instruction-level observation, not a meaningful Rust
field or a stable ABI promise. Root payload visitation starts at +16. The Time
visitor's domain and canonicalization are dependencies, not new claims here.

`project.rs::tuple_record` reconstructs this entire selected publication mapping.
`append_reserved` reconstructs the entire non-growing append operation with a
safe explicit precondition. Neither function claims to reconstruct the complete
6,041-byte reader, allocation, growth or error ABI. These helpers are confined
to this evidence packet; inserting them into the engine would require missing
materialized Bridge2 state and checkpoint integration.

## Native evidence and scope

All coordinates are original ELF virtual addresses. `native.json` records four
bounded windows and their actual indexed FDE extent, `0x1b463b0..0x1b47b49`.
`observations.txt` preserves original instruction bytes; no normalization masks.

- `0x1b46d2b` calls Time reader `0x269ee20`. Its status must be 9 and its
  decoded date dword must be nonzero. The date is retained in R13D and the
  remaining eight Time bytes in R15. `0x1b46d6f` calls payload reader
  `0x1b18ec0`, with output at stack +0x1e0. At `0x1b46d7c` payload +0x38
  is checked against error niche 6 before any successful publication.
- The copy chain `0x1b46d84..0x1b46f6a` moves and rearranges these byte
  origins. At `0x1b46f6a` the tuple arity must equal 2; otherwise the path
  writes error niche 6. The successful path through `0x1b46f73..0x1b46ffb`
  stores the event at stack +0xf8 (`0x1b47012`), then stack +0x58.
  `0x1b470a5` checks this niche again before reaching `0x1b466fd`.
- `0x1b466fd..0x1b4677e` stages the 72-byte prefix at stack +0x220,
  retains the event in BPL and the final seven bytes at stack +0x128.
  Final stores `0x1b465ed..0x1b46648` write every record byte, including
  overlapping four-byte stores for the seven-byte suffix.
- The ring header is capacity/data/head/count at stack +0x108/110/118/120.
  Count is compared with capacity at `0x1b4678e`. Nonfull storage reaches
  `0x1b465b7`, increments count, computes head + old count, subtracts capacity
  iff that sum is at least capacity, and multiplies the index by 80. The full
  case calls growth through slot `0x64e2790`; its behavior is excluded.
- Initial reservation clips the announced nonempty sequence count to 0x3333
  records and initializes head/count to zero (`0x1b46542..0x1b46593`).
  The selected append operation preserves order regardless of a valid head.
  Wrapped synthetic fixtures test that operation; they are not evidence that
  the initial non-growing decoder creates a wrapped ring.
- The existing event-kind packet is freshly extracted from the ELF and
  compared with its saved native record. Its payload +0x38 descriptor and
  six-way LE64 visitor are supporting joins, not new coverage. This packet
  does not rerun or claim the entire older fold-order packet.

Overlap review included the catalogue's empty seed records, engine sample
leaves, DVP fold/event-kind packets, DVS writer, alternate Bridge2 decoders,
and the tuple-number-reader comparison. Saved follow-up commit
`ac212c7c6a50695ded6f740ab768ac06866f721c` is absent from this refreshed tree;
its dependency hashes still match current files. Its original evidence is
preserved in Git and not duplicated or credited here. The Time codec lead was
excluded after finding the existing full Context encoder recovery.

## Offline replay and controls

From repository root, no arguments:

```sh
python3 -B research/work-items/RE-009-i3929-integration-leaves-dvp-tuple-publication/replay.py
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU objdump 2.42 for exploration,
rustc 1.95.0 (`59807616e`), edition 2024. Builds run serially at opt-level 0
and 2 under ignored `work/w48/dvp-tuple`. No network or captured code runs.
Dependencies and packet files have SHA-256 manifests. Optional `--capture`
writes initial native observations; normal replay changes no tracked files.

The checker propagates **uninterpreted byte-origin labels** through explicitly
selected straight-line MOV/LEA windows. It does not evaluate native branches,
execute instructions on concrete inputs, call target code, or emulate the
reader. Selected branch conditions and append arithmetic/stores are separately
asserted from decoded operands. Its result becomes the Rust comparison oracle.
Three changed copy operands must change or invalidate the provenance result.

Actual results are in `offline-log.txt`: 4,990 comparisons at each optimization
level, capacities 0..12, all heads/counts through each capacity including invalid
headers/full rings, six event tags, and 76 individual input-byte perturbations.
Every untouched slot and count on refusal is checked. Successful event streams
are compared in logical order against the input sequence plus the new LE64 tag.
Six separately compiled mutants are rejected: payload shift, reversed Time,
ignored head, incorrect wrap fence, lost padding and shifted event source.
Fixtures and expected outputs are synthetic/static-derived, not captured roots.

## Limitations and next question

Assumes successful Time/payload decoding, exact tuple arity, valid immutable
materialized storage, nonfull allocated capacity and valid event tags 0..5.
Safe Rust header refusal and poison inputs are harness controls, not target
checkpoint admission behavior. Full/zero-capacity cases are refused rather
than modeling growth. No native ABI/byte equivalence, allocator/unwind closure,
complete parser, actual H/H+1 checkpoint, or full state-root parity is claimed.
The engine and all acceptance claims remain unchanged. Next: close the growth
helper's preservation of initialized records, or integrate a fully qualified
checkpoint decoder with the already established root consumer.

## Verification

`make -j2 doctor verify` passed: analysis_ready=true, exact_rebuild_ready=false;
10,600 packet manifests / 77,005 entries checked before this final verification
note. `make -j2 reproduce` reproduced both authenticated inventories. Packet
replay passed from repository root and `work/w48`; `sha256sum -c MANIFEST.sha256`
and `git diff --check` passed. Verbose logs are under ignored `work/w48`.
The coordinator owns full-suite/catalogue validation. No hosted CI claim.
