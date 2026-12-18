# RE-001 #3906 · String-key map in SetReferenceOracleConfig

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference cd48e6e269. Do direct JSON and buffered sequences
use the same row layout and cleanup for the oracle change map?

## Observations

[changes.py](changes.py) verifies these ELF virtual addresses against
the digest above. The two parent paths reference the same derive text
`struct variant VoteGlobalAction::SetReferenceOracleConfig with 3 elements`
through different RELATIVE entries, 0x6422798 and 0x642bdd8. The tuple
readers call different value readers. Both reference
`struct UnvalidatedReferenceOracleConfigChange with 5 elements`
through 0x64222b8 and 0x642b818. The checker follows the actual calls
and validates the descriptor lengths and resolved bytes on both paths.

| Path | Parent and dispatchers | Visitor call | Visitor FDE [start, end) | Tuple → value |
|---|---|---|---|---|
| StrRead | 0x1e11970 → 0x2d8eb70 | 0x2d8ec61 | [0x27d74b0, 0x27d7753) | 0x1de0150 → 0x1ecafc0 |
| Owned content | 0x213e700 → 0x2125830 → 0x1fda8d0 | 0x1fda985 | [0x27d1260, 0x27d153d) | 0x21f1440 → 0x2062270 |

The buffered visitor compares its hint against 14,563 at 0x27d1286,
the floor of 1 MiB divided by 72. Both cleanup loops advance by 72
and skip freeing the optional buffer on a signed nonpositive test
(JLE at 0x27d7662 and 0x27d1452). Both use growth slot 0x64e65a8,
row cleanup 0x277ade0, vector cleanup 0x277b800 and custom error
0x2e322d0 with the 13 bytes `duplicate key` at 0x5f7454.
The tuple expectation tables 0x6421cf8 and 0x64272a8 have the same
slot +24 target 0x26a13d0. Its object and literal `a tuple of size 2`
are checked via the two corresponding object table relocations.

## Implementation and comparison

[src/lib.rs](src/lib.rs) instantiates wave 5 SmallMap with String
and the RE-008 change model. The tagged enum supplies owned content
to Serde. Its names and representation are harness choices. The
layout and key attribution are inferences from the tuple readers,
direct string decoder, labels and cleanup. This does not recover
the original application types or the full vote wire format.
At five codegen units the same string-only probe yielded 678 and
736 bytes. Seven units reproduce the signed cleanup branch and both
complete extents. The original compiler partition remains unknown.

| Visitor | Raw equal | Outside relocation fields | Fields | Matching LSDA bytes |
|---|---:|---:|---:|---:|
| StrRead | 629/675 | 627/627 | 12 | 24 |
| Owned content | 680/733 | 677/677 | 14 | 28 |
| Total | 1,309/1,408 | 1,304/1,304 | 26 | 52 |

Two distinct relocation-qualified visitors, zero raw-equal functions.
[census.json](census.json) records FDEs, CFI, LSDA, object symbols,
hashes, raw differences and the exact four-byte PC32, PLT32 and
GOTPCREL fields with addend -4. [bodies.bin](bodies.bin) retains
the unmodified object code. Both ±1 shifts, changes to the entry,
stride, JLE, last call and buffered cap are rejected. Flipping one
bit in each masked operand independently passes the byte mask and
fails the destination check.

[offline.log](offline.log) records uncredited helper comparisons.
The checker resolves the two growth references to the exact symbol
in the alt_state_decode object and compares against 0x43bc2f0. The
tuple readers agree outside relocations (898/898 and 825/825).
The three 53-byte pair cleanups at 0x277ade0, 0x1da38d0 and
0x21d77c0 receive no separate credit.

## Limitations and next step

The shared builder 0x2da2310 is 622 vs 432 bytes (source vs target).
The change readers at 0x1ecafc0 and 0x2062270 are 3275 vs 3348 and
3810 vs 3743. Buffered key decoding at 0x211eb80 and peek_error at
0x1d75420 also differ in length. Transitive calls, other data and
vtables, allocator bodies, CIEs and final link placement remain open.
Next isolate the direct map arm 0x27c7dd0 reached at 0x2d8eda5.
No gate change or component denominator claim.

## Reproduce

From the repository root on Linux x86-64 with locked dependencies
cached, run the following. [check.sh](check.sh) builds twice in new
directories with rustc 1.95.0, ThinLTO, overflow checks and saved
objects. It never runs the probe or the captured node. The optional
directory argument rechecks two existing builds.

```sh
p=research/work-items/RE-001-node115-oracle-changes-27d74b0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" >work/changes-replay.log
cmp work/changes-replay.log "$p/offline.log"
```
