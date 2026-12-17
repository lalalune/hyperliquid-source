# RE-010 #3919: complete funding split/collect bridge candidate

- Component: exchange; Linux x86-64 hl-node #115.
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source/reference base: `d448906aa8ddf1433cf75a57e8d4757c278f0a54`, coordinator snapshot
  `refs/remotes/coordinator/w11`. No networking or target execution.
- New independently authored MIT Rust candidate for the complete bridge FDE
  `0x3ebf5a0..0x3ebf866` (710 bytes). This is not a byte identity claim.

## Gap and ownership

Prior `RE-010-node115-exchange-funding/serial-transfer` and `right-handoff`
trace selected paths through this bridge; they do not recover its Rust body.
`RE-010-i3919-exchange-rebuild-serial-folder` recovers its mapper, and the prior
worker's `81c3eee31f79ba51457900f1ac350b188135504a` owns the finalizer recovery.
Neither is redone or credited here. Available packet READMEs, source files and
byte-window registries were searched for this address: no complete Rust bridge
or registered bridge comparison was found. The seed catalogue has no inferred
seeds. Pending coordinator integration remains outside that snapshot review.

This packet adds the bridge implementation and complete-body comparison, with
explicit external contracts for its existing helpers. It does not add a crate,
modify shared registries, change gates, or alter prior evidence. Static ownership
is anchored by this bridge's direct mapper call at `0x3ebf619`, then finalizer
at `0x3ebf640`, and the right funding job's incoming call at `0x371d9b4`.

## Original observations

Coordinates are original ELF virtual addresses. Replay authenticates the whole
file, reads PT_LOAD mappings, checks real `.eh_frame` FDE records, decodes every
byte of the selected body, and retains every direct CFG edge and call binding
in `report.json`. `target.hex` retains the compact original body;
`observations.tsv` retains selected original instructions, bytes and addresses.
This is static disassembly, not an interpreter or target execution.

The recovered body:

1. Halves the supplied total. A half below minimum selects the serial mapper
   regardless of migration or budget. Otherwise nonmigrated zero budget also
   selects serial. The mapper starts with an empty three-word collector plus
   two opaque operation words. Only the returned collector words replace those
   of the original folder before finalization; its original operation words stay.
2. For a migrated job, calls TLS lookup with zero. A present worker supplies its
   registry slot at +0x110; a missing worker calls the fallback registry helper.
   The registry's +0x208 word sets a lower bound on halved budget. Nonmigrated
   positive budget is simply halved, including one becoming zero.
3. Checks producer-length subtraction before constructing the right slice.
   Right rows start at `base + half*152`. The 104-byte join capture includes
   references to total, half and **a two-word splitter (budget, minimum)**.
   The right consumer at `0x371d99a..0x371d9a1` loads both splitter words.
   Left and right captures share those references and preserve both operation
   words. This was checked directly in the consumer, not inferred from a seed.
4. Joins through `0x3b914c0`. A non-null left tail and right head splice through
   node +24 and +32, keep left head, take right tail and add lengths with wrapping
   machine arithmetic. Null right head returns the left triple unchanged.
5. Null left tail returns the right triple and destroys any left head chain.
   Each successor's previous link is cleared before releases. It visits only
   initialized 104-byte rows, releases each nonempty record allocation using
   row +24 capacity times 72 and row +32 pointer, then releases outer capacity
   times 104 and the 40-byte node. Spare capacity rows are not visited.

Names such as budget, migrated and registry are interpretations supported by
these operations and existing call-path evidence. The native nominal types and
original source spelling remain unknown. List lengths and operation words stay
opaque except for the observed operations. Deliberately inconsistent list triples
in tests are branch controls, not a claim that normal Rayon output has that shape.

## Implementation and helper boundaries

`recovery.rs` is a complete native-shaped body candidate using ordinary Rust
control flow and typed pointer structures. It contains no assembly or copied
machine code. Unsafe pointers require correct allocation, alignment, lengths,
unique ownership and live captures through join completion. It is not a parser
for arbitrary memory. The seven external helper declarations remain unresolved
link boundaries; fixture implementations are test doubles, not target closures.

| Rust boundary | Original binding | Limitation |
| --- | --- | --- |
| `funding_map` | direct `0x3914040` | separate prior mapper recovery; ABI/link closure open |
| `funding_finish` | direct `0x35c3610` | prior worker finalizer; no duplicate comparison |
| `funding_join` | direct `0x3b914c0` | scheduling, thread interleavings and unwind not reproduced |
| `funding_tls` | direct `0x5bbd780` | synthetic TLS in tests; no services used |
| `funding_registry` | GOT `0x64e4e70` -> `0x5bbc210` | resolved relocation retained in report; runtime initialization open |
| `funding_release` | GOT `0x64df4a0` -> `0x635de30` | exact pointer/size/third operand checked; allocator equivalence open |
| `funding_split_panic` | GOT `0x64df6b8` -> `0x1680e80` | fixture panic replaces native diagnostic data and panic ABI |

The panic path's data references `0x7a160f` and `0x646f068` remain unclosed;
no literal interpretation or inventory change is made. Rust panic formatting,
source locations and unwind metadata do not match. The native writes the right
result into its return storage before left cleanup; the source returns it after
cleanup. Normal final values and release sequence are tested, but externally
observing return storage during cleanup is not covered. No caller ABI or helper
identity claim is made merely because the structs have the observed sizes.

## Reproduce

At repository root, no arguments and no network:

```sh
python3 research/work-items/RE-010-i3919-exchange-rebuild-split-bridge/replay.py
rustfmt --edition 2021 --check research/work-items/RE-010-i3919-exchange-rebuild-split-bridge/{recovery,check}.rs
(cd research/work-items/RE-010-i3919-exchange-rebuild-split-bridge && sha256sum -c MANIFEST.sha256)
git diff --check
make doctor verify > work/w20/doctor-verify.log 2>&1
```

Requires installed Rust 1.95.0, Python 3, pyelftools, Capstone and GNU binutils.
Exact compiler/binutils versions, compiler flags (in replay), hashes, source
relocations and unnormalized full-body comparisons are retained. Replay writes
only `work/w20-split-bridge/`, compiles twice sequentially, verifies equal compiler
outputs, and checks all retained raw comparison artifacts. No Cargo dependencies,
network downloads or more than two build jobs are used.

The fixture program checks 6,824 cases at each of optimization levels 0 and 3:
zero/odd/even lengths; threshold equality; zero, one and maximum budgets;
zero/maximum worker counts; local/fallback TLS; minimum preservation in captures;
invalid split ordering; empty/one/both lists; wrapping length addition;
initialized rows versus spare capacity; nested allocation sizes; predecessor
clearing before freeing; original operation words after mapping; and propagation
of mapper/join fixture panics. Fixtures use only synthetic local allocations.
Forty instruction corruption controls bypass the artifact digest and test the
selected structural facts. Seven separately compiled source mutants must fail
these fixtures: threshold, worker bound, right offset, minimum capture, length
sum, record leaks and mapper trailing words.

## Results and remaining gaps

Two sequential Rust 1.95.0 builds produce the same **704-byte** full body versus
**710 target bytes**. `report.json` and `validation.txt` hold exact results.
All 6,824 cases pass at both optimization levels; 40 structural corruptions and
seven compiled source mutants are rejected. Unequal full extents earn
no aligned-byte count, normalization mask or identity credit. The complete
candidate closes the missing Rust bridge-body recovery, not the external helper,
allocator, panic, unwind, scheduler, ABI or whole-ELF acceptance requirements.

`make doctor verify` passed on the assigned snapshot. Doctor reports analysis
readiness separately from exact-rebuild readiness; optional tools remain absent.
Full-suite/catalogue validation and shared registration belong to the coordinator.
`make reproduce` is not applicable: no inventory/literal analysis was changed or
interpreted. No gate change is requested. Next establish actual helper ABI/linkage
and compare scheduler capture consumption before attempting integrated execution.

Development checks corrected an initially scalar splitter to the observed two-word
capture before the recorded build. The first evidence-generation run stopped at
the expected missing retained report; after retaining its generated raw outputs,
the no-argument replay was rerun to check them. Neither is reported as a passing
equivalence result.
