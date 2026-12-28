# RE-001 #3906 and RE-002 #11364 · typed alert trackers

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static evidence and offline builds only. This packet owns the compiler
probe and its replay, with controls in `tests/test_foundation_tracker_frames_115.py`.
The related CLI change is PR #55780 in `src/hl-node/src/send_slack_alert.rs`.

## Question and result

Can the two constructors, both formats of file I/O, reload and the message
matcher be reproduced together with the same rule type? One ThinLTO build
does so. Across the three configurations below all 18 complete functions
match the fixed instructions, placed operands and unwind records. They
cover 17,912 bytes with 458 relocation fields. Only the following six
addresses add verdicts to the frozen Foundation unwind list.

| Node start | Bytes | Interpretation and evidence |
| --- | ---: | --- |
| 0x1503330 | 830 | Map reader called at 0x154dba6. The model uses a string map as an overlay. |
| 0x1503d50 | 862 | String reader called at 0x1563458 in the address lookup. |
| 0x1549950 | 1,224 | Rule reload from 0x150a5cc, calling the same reader at 0x1549b79 as the constructor does at 0x154a535. |
| 0x16e5710 | 1,155 | Load or default, called at 0x175cf4b. Its reader at 0x1740070 also matches. |
| 0x2c7f100 | 595 | Fixed path load, called at 0x2ae6f9b with the promoted name `firewall_ips`. |
| 0x57d2200 | 980 | Load or default called at 0x5644e73. |

The auxiliary 0x1740070 and three library rows (0x150cd90, 0x154f600,
0x154f680) add no Foundation count. Eight other Foundation starts already
had exact unwind verdicts. Importing one verdict per start gives 4,980
exact and 267 unassessed over 5,247 functions. All seven open code
bodies remain open, including the handler at 0x1509b70 and address
lookup at 0x1562670. No milestone changes.

## Distinguishing the two constructors

The initializer calls 0x154a360 at 0x150c035 then 0x1549e20 at 0x150c046.
The two 1,341-byte objects have identical unplaced code. Each has 47
operands. The compiler's promoted string pointer and length, the target
relocation and the actual referenced bytes distinguish the file stems.
The adjacent format at 0x43ec01 supplies the tracker directory and JSON
extension. The same build supplies each of these callees.

| Constructor | Name record | Reader | Writer | Cleanup |
| --- | --- | --- | --- | --- |
| 0x154a360 | 0x63fbf80, crit_msg_ignore | 0x15039e0 | 0x1504c10 | 0x154f680 |
| 0x1549e20 | 0x63fbf70, bug_alert_ack | 0x1503670 | 0x1504330 | 0x154f600 |

Both constructors test the result of the call through 0x64e0950
(0x1500d20) at +0xa6. The zero branch at +0xa8 goes to +0xdc
and reaches the default writer at +0x11d. For an existing regular
file, the load arm calls the reader at +0x1d5. The two read-error
calls at 0x1503bc2 and 0x1503852 resolve to 0x15040b0. The constructor
fallback reports through 0x64e0b18 at +0x2e0 and keeps the error at
tracker offset 0x48. This supports PR #55780's distinction between a
failed read and an absent file. The archived
[reentrant report analysis](../RE-012-i3929-send-slack-alert-reentrant/)
checks the loader strings and the separate handler report.

The earlier [reload model](../RE-001-node115-critical-rules-reload/)
materializes the caller location. Keeping that observation in the
combined model gives two 885-byte readers. Both have a ten-byte
store and address computation at +17, then a ten-byte alignment NOP
at +310. Removing just the forced observation while retaining
`#[track_caller]` gives the node's 869-byte bodies with four-byte
NOPs at +300. The two control records are excluded from the ledger.

## Reproduction

Run in the repository root with the locked dependencies and Rust 1.95.0.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-trackers
root=$(mktemp -d "$PWD/work/tracker-models.XXXXXXXX")
bash "$p/build.sh" "$root"
python3 -B "$p/replay.py" --objects "$root"
python3 -B "$p/replay.py"
python3 -B -m unittest tests/test_foundation_tracker_frames_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The script copies the reload harness to scratch, uses the
[matcher](../RE-002-i3929-p01-crit-msg-ignore-check/) and
[writer](../RE-001-i3906-foundation-dec24-wave7/) source, and enables
Chrono's serde feature. It models expiry and the acknowledgement time
with NaiveDateTime. The caller roots keep the readers and matcher visible.
The compile-only control and combined builds save the objects before
linking. The two other builds reuse the
[named-result configuration](../RE-001-node115-foundation-tracker-load-or-default/)
and [fixed paths](../RE-001-node115-foundation-tracker-load-paths/).
All use 16 codegen units. A separate Rust test executable uses only
synthetic files in the scratch directory and the system allocator.

`records.json` preserves unplaced code, field types, names and addends,
compiler literals, source FDE spans and decoded frames. Labels omit
directory-dependent crate and LLVM suffixes. Rebuild comparison permits
movement of a source FDE within the compiler section and renumbering
anonymous data labels. It checks the FDE length and all decoded fields.
The only placed bytes are four-byte PC32, PLT32 and GOTPCREL fields
at disassembled operand positions. `placements.json` gives all observed
destinations and resulting hashes. No instruction, padding, frame
program or exception table is removed from the comparison.

Placements use #115 destinations. The replay checks internal calls,
30 GOT bindings, two formats of string storage and selected caller sites.
Other helper bodies, vtable contents and source locations remain separate
questions. Expansion, logging and publication have stand-ins, and the
generic loader models still use substitute value types. These results
neither identify every original type nor reproduce the linked executable.
