# RE-007 #3916 · Compact risk retention through the first margin tier

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `2c805381113feb492106d1a1f7125d14f4204835`. Addresses are ELF VAs.

Can one Rust build drop default entries on both deque loops using actual
tier-dependent equality? The original [predicate](../RE-007-node115-risk-leverage-default/)
used asset modulo 12 and opaque words. The [retain probe](../RE-001-i3917-bridge-retain-predicates/)
used a substitute predicate. The [assets probe](../RE-004-i3908-perp-and-spot-meta-wave2/)
returned an empty tier map at the lookup boundary. All three FDEs were already
registered. This is a connected implementation and independent placement check
for those rows, with **zero new coverage**. No registry or gate changes.

## Rust and replay

Under `src/node115-risk-leverage-default/src/`, connected.rs joins deque
retention, the original MIT predicate pattern and default derivation.
tables.rs supplies typed metadata and lookup over caller-provided tables.
cases.rs exercises that path. The digest-pinned main.rs and Cargo files stay
unchanged. Run the new units directly via the verifier. Only std and the
local tables rlib are needed. The probe takes function addresses to preserve
the ABI. The verifier builds with rustc +1.95.0, x86_64-unknown-linux-gnu,
edition 2021, -O, overflow checks, embedded bitcode, one tables CGU and
three probe CGUs with thin LTO. It retains pre-link objects using -Csave-temps
and -Clinker=true. A separate optimized Rust test executable runs locally.
The captured ELF is read only as data.

```sh
p=research/work-items/RE-007-node115-part-risk-56-proof
mkdir -p work/r56
make doctor
make verify
CARGO_BUILD_JOBS=2 python3 -B research/work-items/RE-007-node115-risk-leverage-default/verify.py --rebuild >work/r56/old.log
cmp "$p/baseline.log" work/r56/old.log
python3 -B "$p/verify.py" >work/r56/replay.log
cmp "$p/offline.log" work/r56/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor passed. Main verification passed artifact verification then stopped
in verify_packets on the unrelated `src/node115-agent-erase-state/nonce.rs`
digest. Earlier base f7af0efa5b reported the unrelated
`../../../tools/node115_lu_bintableinit_caller_6sites.py` mismatch.
The original predicate rebuilt twice identically. See baseline.log and
offline.log for compiler, source hashes, raw object and target bodies,
disassembly, relocations, controls and results.

## Observations

| FDE start | same-size .text starts | unique matches | raw equal | equal outside RELA |
|---|---:|---:|---:|---:|
| 0x454f450 | 46 | 1 | 653/672 | 652/652 |
| 0x448b970 | 189 | 1 | 89/93 | 89/89 |
| 0x420adb0 | 62 | 1 | 397/409 | 397/397 |

The verifier reads actual .eh_frame records, checks internal branch targets
against decoded instruction boundaries and accounts for every call. It
compares FDE instruction bytes after empty augmentation, ignoring trailing
zero padding. No LSDA occurs in these three FDEs. CIE and whole unwind
section identity remain open. It excludes exactly nine four-byte ELF
relocations in the body search. Each destination is unique even without
those fields. The three PLT32 symbols resolve to definitions in the same
build. Evaluating S + A - P with those independent placements reproduces
all 12 direct-call operand bytes without modifying any code. Peer calls at
0x3cea9a2 and 0x3878ab4 independently reach the outer and inner FDEs.

Both 0x454f4dd and 0x454f5aa call 0x448b970. The OR at entry consumes
+0x30 and +0x10 before the call at 0x448b997. At 0x420adb0 the quotient
and remainder by 10000 select the metadata partition and row. The
lookup through 0x64e6dc0 reaches 0x3c43150, which splits IDs at 50.
The returned +16 pointer leads to a deque front or leftmost tree entry.
An empty map yields 3. Otherwise only the low byte at tier +24 determines
the result capped at 20. Nonzero mode yields tag 1 and a zero +8 word.
The predicate compares +8 only for matching tag 1 and equal +4 values.

The other two GOT calls resolve through RELATIVE records to panic helpers.
The 32-byte assertion text matches. The deque Location matches by library
suffix and 971:9, with different path roots. The unwrap Location differs
from target l1/src/perp_meta.rs at 163:38. No external placement claim.

## Controls, inferences and limits

Three tests cover a wrapped first tier, empty maps, a multi-level tree,
IDs 49/50, limits 0/19/20/21/255, invalid partition and index guarded
by each zero-tested field, and stable wrapped retention with tag, value
and signed balance differences. Corrupting the target copy at +3 changes
the +48 read to +56. Flipping +40 redirects the call by one byte inside
a masked field. Both fail for their respective reasons.

Names, signedness, mode labels and the 20-byte user's role remain inferred.
The built-in vector is a fixture extension beyond the observed prefix.
Its contents and lazy initialization, full lookup and panic bodies are
outside this comparison. An earlier single-CGU direct deque wrapper
produced 570 bytes and elided user copying. Passing a captured predicate
through generic retain across CGUs reproduced the 672-byte body.
This does not establish the original source organization or linked ELF.
Next compare the typed lookup and built-in table initialization independently.
