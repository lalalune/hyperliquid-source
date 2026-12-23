# RE-010 #3928 · Does the matched L1Map entry call a matching demotion collector?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker B, original checkout `84a4baf3e7cf2191f7e6b0f1a262c3c94e6255cb`.
MIT additions. Issue lead from staking, registered under foundation with
rust-alloc and rust-core dependencies. No change to staking ownership or gates.

**Result.** The entry's own compiler relocation at +164 now names the
626-byte collector in the same compilation. The earlier concrete build
gave 723 bytes. Its replacement also names the matching reserve and
partial-vector cleanup functions, and reserve names the matching growth
function. Each definition was selected by its caller's ELF symbol.
All five ranges already have windows. This adds four verified call
relationships and zero new addresses or bytes.

## Prior evidence and scope

The [issue attempt](../RE-008-i3928-l1map-entry-3cd31a0/) used a 20-byte
outer key and measured 1,004 bytes. The [oracle entry](../RE-001-node115-l1map-oracle-entries/)
superseded that lead with a 16-byte tagged key, a 56-byte value containing
a nested map and three words, and a complete 940-byte match after placement.
Its census retains a 723-byte demotion mismatch. The separately registered
[626-byte body](../RE-001-node115-upper-l1map-row-drops/records.json)
uses function 5, a Bytes<16> key and an inner L1Map<u64,u64>. That comparison
does not bind the oracle entry to its own emitted collector. The previous
[pair A](../RE-010-node115-i3928-pair-a/) and [pair B](../RE-010-node115-i3928-pair-b/)
cover vote totals and unrelated unwind records. The intervening epoch and
register-validator updates concern different paths.

The seed list is empty. I checked the root registry and the listed shards,
including fp-staking, against the five ranges. At
`096c7dee79fc1dac5e138402b8983d7c1cf10883` the selected IDs, bounds and
body hashes still agreed with the original base. Existing rows are in
fp-foundation (entry), foundation-upper-l1map-row-drops (collector),
dep-rust-core-02 (cleanup) and dep-rust-alloc-01 (reserve and growth).
No candidate rows are eligible. No live registry or current commit check
is required on replay.

## Evidence

Change types: non-ui

Test results: [Offline validation](validation.log) covers two negative builds,
two clean final builds, eight Rust tests and a separate boundary mutant.
All original addresses below are ELF VAs with exclusive ends. Subtract
0x1000 for the file offsets of these code ranges.

Proof of change: [Raw records](records.json) preserve compiler commands,
source hashes, selected object hashes, whole raw and placed bodies,
relocations, target bytes, exception tables, frame records and negative
results. [Disassembly](target.asm) covers the five complete target bodies.
Each has a complete STT_FUNC and a decoded node FDE of the same extent.

Runtime logs: [validation.log](validation.log) is the offline replay.
Only the independent tests and their deliberately changed build execute.
The target is read statically. Repository-wide checks belong to the coordinator.

| Function | VA range | Raw equal | RELA fields | Placed equal | FDE / LSDA bytes |
|---|---|---:|---:|---:|---:|
| Entry | 0x3cd31a0..0x3cd354c | 889 | 14 | 940 | 84 / 64 |
| Demotion | 0x3ddb3a0..0x3ddb612 | 575 | 13 | 626 | 84 / 60 |
| Vector cleanup | 0x3d8c280..0x3d8c2de | 79 | 4 | 94 | 60 / 12 |
| Reserve | 0x43bd910..0x43bd99e | 130 | 3 | 142 | 44 / 0 |
| Growth | 0x43bd550..0x43bd639 | 217 | 4 | 233 | 56 / 0 |

### Observations

* NEG overflow at 0x3cd31c4 and unsigned below 32 at 0x3cd31ca jointly
  select the transition. The caller clears root and count at +8 and +24,
  writes the iterator count at rsp+0x70, then passes rsp+0x30 in RSI
  and rsp+0x10 in RDI at 0x3cd3243 (`e8 58 81 10 00`). After the call
  it loads three result words, calls 0x39371d0 on the emptied tree and
  stores the new ring with head zero before searching at 0x3cd328c.
* The collector reads the count at RSI+0x40 and scales by 72. It
  checks the allocation bound at 0x3ddb3ce. At 0x3ddb45a it compares
  the reloaded length with capacity. The excess path calls 0x43bd910
  at 0x3ddb5a4 with alignment 8 and stride 72. The call at 0x43bd96f
  reaches 0x43bd550. The branch exists in the compiled function.
  An ordinary intact tree iterator has an exact length, so these tests
  make no claim of taking the excess path.
* At 0x3ddb4d6 the loop calls 0x390d680. A null result or the
  0x8000000000000001 sentinel ends the loop. It reads a 56-byte value
  at node+0xb8+56*index and a 16-byte key at node+16*index. It advances
  the initialized count only after writing the row, then steps by 72.
* The eight call-site records at 0x30eaa0 distinguish the landing
  pads. A failure at 0x3ddb4d6 lands at 0x3ddb5d5 and saves R12 as
  the initialized length before dropping the remaining iterator at
  0x3ddb5e2. A reserve failure lands at 0x3ddb5b8 and uses the copy
  at rsp+0xc0. A failure during the ordinary iterator drop at 0x3ddb567
  lands at 0x3ddb5d0 and skips a second iterator drop. The paths join
  for vector cleanup at 0x3ddb5ec. That call's landing pad is 0x3ddb60c.
  The vector wrapper drops elements at 0x3d8c287, then releases a
  nonzero capacity scaled by 72 on normal and exceptional paths.

### Implementation and comparison

[verify.py](verify.py) reads the historical MIT inputs with local
`git show`. The map is pinned to
`648288db372f8283fe836228dbbdc21efbcad1b0` and its recorded hash.
The later map repeats the demotion expression in remove, invalidating the
old packet's single-occurrence check. In scratch the verifier applies
the original early vacant binding to the historical entry. It uses the
original base for the oracle entry, [key](../RE-007-risk-oracle-tree-search/search.rs),
[allocator](../RE-001-node115-oracle-row-cleanup/cleanup.rs) and
[reallocation](../RE-008-node115-close23-staking-proof/realloc.rs) inputs.

1. ThinLTO import limit 45 reproduces the previous 723-byte body exactly.
   Its dying_next fields are at +295, +467 and +525. The cleanup loop
   is inlined on the normal path.
2. With just the limit changed to 100 the entry stays byte-identical,
   the collector has one dying_next field at +311 and the normal
   iterator destructor is called out of line at +456. The collector
   occupies 626 bytes. The allocator's default growth still produces
   349 bytes against 233.
3. The final build uses the existing realloc adapter and
   [consumer.rs](consumer.rs), an additional owner collecting tree keys.
   The adapter supplies realloc and rallocx imports. The key consumer
   changes object partitioning. A scratch build with the adapter alone
   had matching text and 88-byte entry and collector FDEs with four
   extra trailing zeros each. The final two builds match both 84-byte
   records in full. The extra consumer is a compiler context choice.
   Its presence in the original program is unknown.

Zero of five bodies are raw equal. All five agree after placement.
Raw agreement is 1,890/2,035 bytes, with 1,883/1,883 equal outside 38
four-byte fields. The only excluded positions in that last diagnostic
are actual PLT32 and GOTPCREL operands. The final comparison masks
nothing. It writes S + A − P into zero placeholders with A = −4 using
the reviewed destination or slot VA, checks instruction forms, repeated
symbol consistency, dynamic RELATIVE slots and the resume PLT import.
The CIEs at 0x103d604 and 0xca6ed8, all 328 FDE bytes and 136 bytes
of exception tables including alignment agree after placing CIE,
personality, PC and LSDA references. No CFI padding trimmed.

[Tests](cases.rs) exercise 70 tree lookups including empty, 11/12,
31/32/33 and 64/65 sizes. They check key order, exact length and
capacity after demotion, head position, payload addresses and all
nested values including wrapped rings and recursive trees. A separate
path grows from 31 to 32 on a miss, wraps 64 rows, then checks a hit
and promotion on a miss. Changing the strict tree test to inclusive
must fail at 32. The comparator rejects 2,035 one-bit changes, ten
truncated or extended bodies, 38 redirected operands, 38 wrong kinds
and 38 wrong addends.

## Reproduce

Run from the repository root on Linux x86-64 with both Git revisions
available locally, Python 3.14.10, Capstone 5.0.7, rustc 1.95.0
(LLVM 22.1.2) and a system linker for tests.

```sh
p=research/work-items/RE-010-node115-i3928-step2-b
python3 -B -u "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier checks the target SHA-256, uses standalone rustc with
one job, 16 codegen units and one LLVM thread, saves ThinLTO objects
and uses true as the linker for those builds. The system-allocator
tests have one codegen unit. No Cargo graph or network is needed.
Temporary files stay under work/i3928-step2-b. The optional `--write`
regenerates only records.json and target.asm.

## Remaining limits

The model explains ownership transfer for these tagged oracle rows.
Nominal types, original build flags, actual allocator and panic bodies,
dynamic execution, transitive identity and whole-image layout remain open.
These placements use reviewed target coordinates. They do not predict
a linker's layout. The same build has raw matches for the two search
helpers, outside the table. The other local definitions remain unequal.

| Destination | Compiler / target bytes |
|---|---:|
| 0x39371d0 tree drop | 1,049 / 1,065 |
| 0x38933f0 promotion | 483 / 484 |
| 0x4532720 slice drop | 934 / 308 |
| 0x390d680 iterator step | 958 / 938 |
| 0x393d7c0 iterator drop | 969 / 985 |
| 0x3da7270 element drop | 934 / 340 |

In particular the higher import limit loses the earlier slice-drop
match. No cross-build substitution is used. The next question is whether
the same collector can retain the outlined nested iterator while
reproducing the 938-byte outer step and the original slice destructor.
