# RE-010 · #3912 · Compiled unwind records of action-wire functions that had none

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node is read as data and never run.

## Four additional compiled frames for #3912

At d59056ee92d the binary inventory counted 5,909 functions. Ten lacked
an exact unwind comparison in the merged ledgers and data windows.
Four already had matching code. [buffered.py](buffered.py) locates each
unplaced body in a fresh Rust object, requires every byte to agree with
the archived unlinked body, then checks all fixed code bytes against #115.
It extracts the associated CIE, FDE, exception table and relocations into
[unwind.jsonl](unwind.jsonl). The earlier rows and snapshot are unchanged.

| Body | VA | Code bytes | Fixed | FDE | Exception table |
| --- | --- | ---: | ---: | ---: | ---: |
| [MultiSigPayload](../RE-010-node115-action-wire-open-readers/README.md) | 0x20f00b0 | 4,570 | 4,166 | 84 | 213 |
| [DelayedAction](../RE-010-i3912-delayed-action-3bee640-115/README.md) | 0x3bee640 | 1,255 | 1,151 | 80 | absent |
| [JSON OidOrCloid](../RE-010-i3912-oid-or-cloid-json-115/README.md) | 0x421ad40 | 527 | 463 | 68 | 53 |
| [MessagePack OidOrCloid](../RE-008-i3912-oid-or-cloid-rmp-421af50-115/README.md) | 0x421af50 | 498 | 446 | 60 | 37 |

All four ranges, call frame programs including padding, CIEs, personality
names, exception tables and type references agree. The existing verifier
also reconstructs link fields with the #115 layout. [The replay](buffered.log)
rejects 15 changes to ranges, programs, CIEs and table bytes. The merged
comparison now has 5,903 exact unwind records. The six remaining addresses
are the three vote executors and their three token validators. Neither
code coverage nor a gate changes here.

The JSON reader uses the projected variant build and MessagePack uses
the derive build. The MultiSigPayload reader came from the four-unit
wrapped-user build at `work/ms4/directfresh`, with 20 of 21 direct helpers
matching outside relocations. Its drop at 0x2c97a00 still differs. Two
fresh attempts gave no 4,570-byte candidate, the three-unit build at
`work/oid3912/ms` and the four-unit build at `work/oid3912/ms4`. Retain
the documented paths when replaying. Build directories affect the observed
output and the original build layout is unknown.

Run the stored comparison from the repository root. To repeat extraction,
use fresh directories and Rust 1.95.0 on Linux x86-64. No executable
built by the probes or captured node code runs.

```sh
base=research/work-items
p=$base/RE-010-i3912-action-wire-unwind-records
python3 -B "$p/buffered.py"
mkdir -p work/oid3912 work/ms4
m=$base/RE-010-node115-action-wire-open-readers/multisig
WRAPPED_USER=1 MATCH_READER=1 bash "$m/build.sh" work/ms4/directfresh
python3 -B "$m/matched.py" --objects work/ms4/directfresh/objects
HLM_TARGET="$PWD/work/oid3912/delayed" JEMALLOC_OVERRIDE=/usr/lib/libjemalloc.so \
  CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 python3 -B \
  "$base/RE-010-i3912-delayed-action-3bee640-115/compare.py" --rebuild --controls
bash "$base/RE-010-i3912-oid-or-cloid-json-115/build.sh" work/oid3912/fresh
python3 -B "$p/buffered.py" --objects work
```

## Original snapshot

**Question.** Point 6 of #3912 for action-wire: 169 functions of the list of 5,885 had no compared unwind record
([RE-010-i3912-action-wire-closing-table](../RE-010-i3912-action-wire-closing-table)). Which of them have one when their packets are built
again, and is it the record of #115?

**[Follow-up](FOLLOWUP.md)** · All 16 missing records and all eight padded records in the original snapshot now have exact compiled matches. The counts below describe the original measurement.

## Method

1. [records.py](records.py) `--write` reads the action-wire list (rows of the registry with that component and no library tag), all
   unwind ledgers and the closing table, and lists every function without an equal record in [open.tsv](open.tsv).
2. [steps.tsv](steps.tsv) names the build of the packet behind each function; [step.sh](step.sh) runs it with rustc 1.95.0, offline, with
   the replacement tools of RE-005-node115-action-wire-rodata-low (no linker, no C compiler; objects are complete before the link).
3. `records.py take` searches the objects. A compiled function stands for a function of #115 if it has its size and its code is equal
   outside the relocation fields of the object. Its FDE, CIE, personality and exception table go to [unwind.jsonl](unwind.jsonl) as they
   are in the object, with their relocations.
4. `tools/unwind_registry.py` imports that file. It computes the digest from the stored bytes, so a wrong verdict in the file is refused.

Nothing in unwind.jsonl comes from #115. A frame program derived from the code by a rule (`frame.py` of the closing table) is not a
compiled record; the column `rule` of open.tsv only repeats what that rule says for functions that are still open.

## Result

166 compiled records from 96 builds: 151 equal to #115 and 15 equal apart from up to four trailing DW_CFA_nop, which the
compiler adds when the record is the last of its section. 58 of them have an exception table. No function is
left with equal code and a different record; 0x44c83f0 was the only one, see below. 54 records come from builds that edit a library source.

The list has 5,914 functions now ([summary.json](summary.json)):

| Unwind record | without these records | with them |
| --- | ---: | ---: |
| cfa-and-table, with table | 1 | 0 |
| equal, with table | 2,683 | 2,726 |
| equal, without table | 3,151 | 3,164 |
| none, with table | 36 | 16 |
| none, without table | 13 | 0 |
| padding, with table | 10 | 8 |
| parts, with table | 20 | 0 |

`parts` means that only the exception table had been compared. The first column has what other packets and data windows landed until this
snapshot, among them records of functions that are also stored here from another build.

Of the 169 functions that point 6 counted: 147 equal, 3 equal, other owner, 16 none, 3 padding.

Still without a compiled record (16; all rows are in open.tsv): 0x2d44b30, 0x36c5720, 0x39fa4c0, 0x3a3e650, 0x3b49960, 0x3b52f70, 0x3bc9b20, 0x3bfe5b0, 0x46d1dd0, 0x51c1f00, 0x5201f30, 0x579ea40, 0x57a2d60, 0x59352a0, 0x5935530, 0x5b58140.

Padding only (8): 0x25f77a0, 0x36ac420, 0x38d91b0, 0x3be5030, 0x421bb70, 0x46de430, 0x4e4c690, 0x5b49490.

## 0x44c83f0

The source of [RE-010-i3912-usd-subaccount-text](../RE-010-i3912-usd-subaccount-text) gave equal code and another exception table. In #115
the calls at +169 to +356 unwind to the cleanup at +671, in that build only +169 to +194. The stand-ins for the text parser
(GOT 0x43099f0) and the scaling function (GOT 0x421e9d0) could not unwind, and the compiler had seen that across the crate. In
[usd/](usd) both can panic. The 707 bytes of code are the same as before, byte for byte, and FDE, CIE and exception table are now equal to
those of #115. The unit also has a second function with an exception table behind it; without that the record is the last of its section and has
four more bytes of DW_CFA_nop.

- Read from #115: the call sites, the landing pad, the frame program, the two GOT destinations.
- Inferred: that the two callees can unwind. The table of #115 shows that the compiler had to assume it; their bodies are not modelled here.

[usd.py](usd.py) stores the compiled body ([usd.bin](usd.bin)) and fills its ten fields with the displacements read from #115, whose destinations were
audited in RE-010-i3912-action-wire-e-relocations-final ([usd-placed.bin](usd-placed.bin)). The registry row has this packet as evidence;
the former row is kept in `prior_candidate`.

## Limits

- An equal record shows that this build gives the frame program and the exception table of #115 for this code. It is not evidence for the
  names of types or callees, and not for a link.
- The column `edited libraries` of steps.tsv marks builds whose script changes a library source (inline marks or bodies). The record is a
  compiled one, but the function stays open under the rule that a body must come from published sources. The marks were taken from a survey of
  build scripts of 2026-12-25; no mark means that the survey found no edit.
- Several functions share one body. The record of one build is then stored for each of them, as each was compared on its own.
- `asof.sh` in a step builds against the sources of the commit that added the packet, because the two action crates changed later.
- The list of action-wire is provisional while owners are decided. `--check` reads the current one and prints what has changed.

## Reproduce

```sh
p=research/work-items/RE-010-i3912-action-wire-unwind-records
(cd $p && shasum -a 256 -c MANIFEST.sha256)
python3 -B $p/records.py --check && python3 -B $p/records.py --self-test && python3 -B $p/usd.py --check
CARGO_TARGET_DIR=$PWD/work/scratch bash $p/step.sh usd-corrected-b     # any name in steps.tsv
python3 -B -m unittest tests/test_action_wire_unwind_records_115.py tests/test_unwind_registry_115.py
```
