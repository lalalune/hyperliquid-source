# RE-004 #3913 · Fee trial child lookup through the standard writer

Fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `222005b74705fb0168d685e548a49d5494a5edfb`. Static only.

## Evidence

Change types: non-ui

Proof of change: child-lookup previously produced a 388-byte inline hash
for a 363-byte FDE. Retaining another fixed-size writer user (other.rs,
MIT) yields both lookup branches in **one object**. The child lookup at
0x4716880 called from 0x51335f7 and 0x5133787 references the very hash
and search sections measured here. The hash in turn passes length 20,
calling the writer at 0x47174b4 via PLT32 at offset 117, addend -4.

| ELF VA start | FDE size | Raw equal | Placed equal |
|---|---:|---:|---:|
| 0x4716880 | 205 | 191 | 205 |
| 0x3ee6c20 | 300 | 268 | 300 |
| 0x4717440 | 363 | 359 | 363 |
| 0x45927a0 | 471 | 471 | 471 |

Runtime logs: offline.log records full bodies, CIE, CFI, hashes and
relocations. Test results: both builds agree. All 13 four-byte operands
are placed, no masked bytes remain. All 1,339 single-byte low-bit changes
fail equality. The prior packet's five file locations and panic slot
checks also run. Retaining a variable-length writer instead gives
470/471 at 0x45927a0. At +33 the object compares r11 with four
(49 83 fb 04), the target compares r8 (49 83 f8 04). This is an
instruction difference even though the fresh state skips this branch.
The extra 32-byte input is a compilation condition, with no claim that
this user exists in the original program.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
(59807616e), Linux x86-64. Reuses the adjacent child-lookup MIT probe,
locked vendor dependencies and build flags (offline release, opt-level
3, overflow checks, one CGU, vendor path remapping). No captured or
rebuilt program executes.

~~~sh
p=research/work-items/RE-004-node115-start-fee-trial/child-writer
mkdir -p work
(cd "$p/../child-lookup" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" >work/i39writer.log
cmp work/i39writer.log "$p/offline.log"
rustfmt +1.95.0 --check "$p/other.rs"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

All four windows already have separate catalogue entries. No new
registration or gate credit. This closes the two direct calls from
this lookup and the nested writer edge only. Panic bodies and the
reverse-membership lookup in the trial caller are outside this build.
Next compare reverse membership with this same address type.
