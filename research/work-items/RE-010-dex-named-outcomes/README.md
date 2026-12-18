# RE-010 #3920 · RegisterQuestion namedOutcomes MessagePack writers

Component dex-registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs and exclusive ends. Two vendored rmp-serde specializations.
No new first-party windows or gate request.

## Observations

The [earlier encoder probe](../RE-007-i3920-dex-registry-outcome-encoders/)
qualifies the two parents. Its nested 728-byte candidate fails both
comparisons. Its named_outcomes model pairs a name and description
with an additional pair of side names, giving 96 bytes per row.
The targets advance by **48**. Each row writes a two-element array
of strings with pointer and length pairs at +8/+16 and +32/+40.
The [fixed-pair scan](../RE-015-node115-rmp-string-pair-sequence/)
observed the ordinary path in the fallible writer. This packet
reproduces both complete bodies and both parents in one Rust build.

| Parent and rel32 field | Child | FDE / LSDA | Raw equal | Outside RELA |
|---|---|---|---:|---:|
| 0x29090a0 +575 | 0x2272770..0x2272c0c | 0x10e7a34 / 0x207b0c | 1107/1180 | 1092/1092 |
| 0x2909480 +460 | 0x22755b0..0x2275a30 | 0x10e7d28 / 0x207c98 | 1079/1152 | 1064/1064 |

The first uses an owned Vec writer, the second a FallibleWriter.
Both parents load namedOutcomes at 0x5ffbac and UnvalidatedCollection
at 0x5eebc4. Both calls resolve to the compiled newtype serializer
for Vec of Pair. The ten-byte _ExtStruct test reaches the expected
tuple rejection at 0x5e90a1 for the reserved name. The 21-byte
name supplied here takes the vector path. The shift by 32 tests
the u32 count boundary. Above it both paths allocate 128 bytes,
read the configuration after allocation and check the buffered count
increment at encode.rs line 525 column 17. The fallible path calls
0x25e8750 on ordinary strings and 0x25e8bf0 when buffering. Its
sequence end is 0x227e2e0 versus 0x227e1b0 for owned output.
The buffered branch and allocation failure are static observations.
No large input was constructed.

## Reproduce

From the repository root on Linux x86-64 with Python 3, pyelftools 0.33,
rustc 1.95.0 (59807616e) and LLVM 22.1.2 run

~~~sh
p=research/work-items/RE-010-dex-named-outcomes
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/dex-named-outcomes.log
cmp "$p/offline.log" work/dex-named-outcomes.log
objdump -d -Mintel --start-address=0x2272770 --stop-address=0x2272c0c artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x22755b0 --stop-address=0x2275a30 artifacts/node/115/hl-node
~~~

[questions.rs](questions.rs) adapts the MIT outcome encoder probe,
using a two-string tuple struct for the three name-description positions.
Nominal types remain inferred. Additional consumers keep generic methods
shared. [census.py](census.py) copies the [batch 10 harness](../RE-007-node115-dex-registry-identity-batch-10/harness/)
at ea08a19031, tree 57e91ce9b22f80b660fb485142bc06f693b09b9b.
It replaces the library root and uses disposable copies of the same
locked rmp-serde 1.3.0 and rmp 0.8.14. UnknownLengthCompound::from
gets inline(always) and write_marker gets inline, retaining line numbers.
The latter hint also appears in the [action-wire comparison](../RE-005-i3912-named-outcomes/)
of a distinct 0x52f9a30 instance. No credit for that instance here.
These are codegen experiments. The original attributes remain unknown.
Cargo uses locked offline release, five jobs, checked overflow, ThinLTO,
24 library codegen units, v0 symbols, save-temps, import limit 100
and an rmp-serde path remap. No probe or captured executable runs.

## Verification and limits

[Unlinked code](bodies.bin), [records](census.json) and [output](offline.log)
are compared on replay. LLVM private numeric suffixes are canonicalized
only in reports. The 44 child fields are four-byte PC32, PLT32 or
GOTPCREL operands with addend -4. The parents have 41 fields including
two PC32 suffix loads with +6 addends. The driver checks placements
against the full bodies, all seven constants, GOT slots, resume import,
CFI and both child LSDAs. It checks every single omission and corrupts
each field and each entry opcode. Field corruption survives masking
but fails placement. No vtable operands observed. No duplicate credit
for Rust aliases at a common section or the two existing parents.

With neither inlining hint the children retain their lengths with
39 non-relocation differences each. Configuration loads move before
allocation. With only the constructor hint both qualify but the
owned string and integer helpers measure 532 and 926 bytes versus
650 and 901. Both helpers qualify with the marker hint. Eight supporting
helpers qualify in this build. Fallible string 0x25e8750
(1176 vs 1184) and unsigned 0x25e9c70 (1744 vs 658) differ in this build.
The [RE-002 encoder archive](../RE-002-node115-rmp-encode-link/)
already supplies both bodies from other builds. Replay rechecks all
1,842 linked bytes against the two FDEs and all 20 destinations.
Substituting the archived control destinations gives 45 and 32
differences respectively. No new coverage for these helpers.
Transitive calls, allocator and unwind behavior, independent linker
placement and full component identity remain unresolved. Next test
the higher-address children at 0x419a670 and 0x419c5c0.
