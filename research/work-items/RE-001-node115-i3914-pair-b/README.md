# RE-001 #3914 pair B · RawSignatureTracker exception records

Component `l1-shared`. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference checkout `c46f43fc0e5afb0a7209083e0039c82aabd73194`. MIT.
Static observation of seven existing windows. No registry, progress or gate change.

Do the compiled tracker and quorum bodies reproduce the complete exception
tables, including the actions that apply if cleanup itself unwinds?
The [previous comparison](../RE-001-i3914-l1-shared-unwind-rebuilt/README.md)
compared call-site rows and counted bytes up to the type base. It stripped
trailing frame padding and left actions and type data undecoded.
[Bulk open.tsv](../RE-002-node115-unwind-comparison/open.tsv) lists these
seven starts as `not-built`. The [section audit](../RE-002-i11364-lsda-section-audit/)
supplies layout anchors. The base progress table reports 552 selected
`l1-shared` windows and 772,282 bytes. Only the seven rows below enter this test.

## Evidence

Change types: non-ui

Test results: [Offline replay](validation.log) passed on the base above with
this packet. Two builds per probe gave identical ELFs. All seven records
passed `tools/unwind_registry.py` validation in memory. Repository-wide
doctor, verify, test and catalogue checks belong to the coordinator.

Proof of change: 367/367 bytes of language-specific data areas (LSDAs)
agree raw. Of 588 frame description entry (FDE) bytes, 520 agree raw
and 588 agree after placement. This includes the full frame instructions
and padding. The common information entry (CIE) shared by all seven
agrees at 28/32 bytes raw for each build and 32/32 after placement.

Runtime logs: [validation.log](validation.log) and [records.json](records.json)
contain the offline comparison, mismatch and controls. Blob triples are
ELF VA, file offset and hex bytes. Site tuples are start offset, length,
landing-pad offset and action index. Offsets are function-relative.
All table addresses below are target ELF VAs with exclusive ends.

| Window | Incoming call | FDE | LSDA | Bytes | Sites |
|---|---|---|---|---:|---:|
| 0x368fa30..0x369057e | 0x3c3c767 | 0x11eee14 | 0x2ba43c | 65 | 9 |
| 0x368eeb0..0x368fa2f | 0x3f0e48e | 0x11eedc0 | 0x2ba3f8 | 65 | 9 |
| 0x3686fc0..0x36872be | 0x368f558 | 0x11ee88c | 0x2b9ecc | 49 | 7 |
| 0x3687710..0x368799e | 0x368dd41 | 0x11ee968 | 0x2b9f50 | 49 | 7 |
| 0x5373810..0x5373aae | 0x537b2b0 | 0x134769c | 0x3a4560 | 49 | 7 |
| 0x53779c0..0x5377de4 | 0x5151abb | 0x134793c | 0x3a4868 | 45 | 6 |
| 0x5377df0..0x5378214 | 0x51525bb | 0x1347990 | 0x3a4898 | 45 | 6 |

The 51 rows include nine action-bearing sites. Every action index 1
selects `7f 00` (signed filter −1, no next action). The exception
specification at the type base is the empty list `00`. No positive
type entries or type-pointer masks occur. All nine pads call via
`0x64df4c0` with RELATIVE addend `0x1680cab` (panic_in_cleanup).
For example, calls at 0x368f9fc and 0x368fa1c have separate pads
0x368fa03 and 0x368fa29. All seven terminal resume calls reach PLT
0x63f0a50, whose indirect jump uses JUMP_SLOT 0x64ee178 for
`_Unwind_Resume`. Rebuilt ELFs have the same symbol bindings.
The panic and personality names on the stripped target use the
registered sysroot comparisons at 0x1680cab and 0x5cad7b0.

## Implementation and comparison

[verify.py](verify.py) uses the existing ELF and unwind parsers and only
the relevant `fp-l1-shared.json` shard. It decodes each selected caller
from its FDE start and checks the E8 target. It checks instruction
boundaries for every site, end and pad in both images. The six distinct
Rust symbols include one reused for both get_quorum windows. Target and
registered source hashes are checked. Fresh code agrees with #115 at
9,622/10,047 bytes raw and 9,583/9,583 outside the prior 116 four-byte
fields (81 PLT32, 25 GOTPCRELX, 10 PC32). Zero raw-equal bodies, seven
relocation-qualified, zero unmatched. Fresh linked bodies differ from
saved builds within recorded fields. These are binding checks only.

For each registered start, binary search in `.eh_frame_hdr` supplies the
FDE VA. The verifier searches the entire `.gcc_except_table` for the
unmodified compiled payload, including the specification terminator and
excluding following alignment. The first four payloads each occur once.
The fifth occurs twice. The last two share a payload with four occurrences.
Each candidate supplies a signed PC-relative pointer at FDE +17.
The other placement fields are the backward CIE distance at +4 and
PC-relative start at +8. Exactly one full 84-byte record per window
matches. Seven alternative placements fail. The shared CIE at 0x103d604
uses a signed displacement at +19 to slot 0x64efa28, whose RELATIVE
addend is 0x5cad7b0. These placements depend on #115 layout.
No payload or call-frame instructions are patched.

## Reproduce

Run from the repository root on Linux x86-64. Recorded toolchain was
rustc/Cargo 1.95.0, LLVM and LLD 22.1.2, GCC 16.2.1, Python 3.14.10
and GNU binutils 2.47. The [script](replay.sh) uses locked offline
release builds, one job, ThinLTO, opt-level 3 and overflow checks.
The MIT [single](../RE-010-node115-signature-tracker-add/probe/),
[pair](../RE-010-node115-signature-tracker-pair-add/probe/) and
[quorum](../RE-010-node115-l1-shared-quorum-and-get-twins/probe/)
probes use only local dependencies. Source, lock and ELF hashes are
in the records. Use an initially empty scratch path for fresh builds.
The log and full linked hashes are environment-specific.

```sh
set -e
D=research/work-items/RE-001-node115-i3914-pair-b
W=work/i3914-pair-b
mkdir -p "$W"
sha256sum artifacts/node/115/hl-node
(cd "$D" && sha256sum -c MANIFEST.sha256)
bash "$D/replay.sh" > "$W/replay.log"
cmp "$D/validation.log" "$W/replay.log"
```

Generation used `bash "$D/replay.sh" --write` followed by normal replay.
Each window rejects a changed action filter with the same site rows,
a truncated specification, altered frame program and wrong personality
(28 controls). No captured binary or probe is executed. Local history
and ledgers were checked offline. Live PR counts were unavailable and
no submission was made.

## Results and limitations

The single-kind build reaches the already compared 548-byte 0x36874e0
counterpart from both quorum calls and reproduces its unwind digest
`05bbc6def5d23274`. This control is excluded from totals.

The pair build calls a **560-byte** helper at probe VA 0x37790.
The target calls at 0x368f558 and 0x368f5ea reach **766-byte** 0x3686fc0.
Both tables occupy 49 bytes, but the cleanup range and pad are
`521+25 → 554` versus `727+25 → 760`. Frame programs also differ.
The separate quorum build at 0x1cd50 supplies the matching row above.
This rules out a single-build match for that edge in these probes.
The source names and cleanup roles remain inferred. No runtime exception
behavior, transitive callee identity, integrated layout or component
completion is claimed. Next test whether the pair caller and 766-byte
quorum can be retained together with both unwind records intact.
