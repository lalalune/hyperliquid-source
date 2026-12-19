# RE-001 #3929 · Display for the jailed-until argument

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 2ad6189c21. One S3 extent with empty attribution. Does the
reference formatter belong to the application, chrono, or core?

## Evidence

The [cap error comparison](../RE-010-dex-cap-tree) identified the two
chrono targets and compared the same adapter inside its larger build.
This isolated comparison tests the defining implementation and distinguishes
two equal-length candidates. It adds one rust-core dependency window.
All addresses are ELF VAs.

At 0x46ef710 the action error Display loads a 16-bit index. Only entry
160 of its 418 signed offsets relative to 0x7d8c1c reaches 0x46f1816.
That arm advances the argument by four, saves a pointer on the stack
and takes its address. A RIP-relative LEA at 0x46f1826 pairs that
reference with 0x3d526f0. The template at 0x44f7f3 starts with a length
of 13 and the text `Jailed until `. See [census.json](census.json) for
the dispatch, arm, template, compiler symbols, control and target bytes.

[stamp.rs](stamp.rs) takes the addresses of the actual core reference
implementations over chrono 0.4.38 NaiveDateTime. Both produce 75-byte
functions under ThinLTO. Display alone matches the complete FDE
[0x3d526f0, 0x3d5273b). Debug differs at +31, supplying T to the
writer method at vtable offset 32. The target supplies a space. A
date or separator failure returns the error bit. Success adjusts the
payload address by four and tail-calls the time formatter.

| GOTPCREL field | RELATIVE slot | Target | Existing Debug comparison rechecked |
| --- | --- | --- | --- |
| +15 | 0x64e1158 | 0x1628bc0 | NaiveDate, 519/519 stable |
| +71 | 0x64e1160 | 0x162a760 | NaiveTime, 554/554 stable |

Two clean builds agree on compiler objects. 67/75 raw and 67/67
outside these two four-byte object fields with addend -4. CFI and CIE
match, no LSDA. A shifted start and a low-bit change in every individual
byte fail comparison or redirect an operand. No second credit for the
caller or helpers. This supports a format and layout, leaving the
original type alias, timestamp origin, dynamic writer, deeper helper
references, data placement and whole executable open. No gate change.
Next trace which writer vtables actually reach the formatting dispatch.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3 and rustc
1.95.0 (59807616e). The existing time-gate lock supplies chrono with
the now feature. Offline release build, 16 units, ThinLTO and checked
overflow. The probe uses a no-op linker. No target or probe execution.

```bash
p=research/work-items/RE-001-node115-jailed-until-display
bash "$p/build.sh" work/stamp-a
bash "$p/build.sh" work/stamp-b
python3 -B "$p/census.py" work/stamp-a work/stamp-b > work/stamp.log
cmp "$p/offline.log" work/stamp.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

To regenerate, append --write to the census invocation, capture its log
and refresh the manifest. Use register.py --register before make catalogue.
