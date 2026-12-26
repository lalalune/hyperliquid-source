# RE-001 #3929 · Which width reaches the shared Err field call?

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `e558ef9e57044b574eaedf34351c5647cdc0fb97`. All addresses are ELF VAs.

The [Result writer](../RE-001-i3929-result-argument-offsets/) selects
0x5a72eb0 for Err. The [field study](README.md)
left the direct call in tag 28 open. The [dispatch comparison](../RE-008-i3926-pair23-B-error-dispatch/)
identifies both tables and the [earlier mempool log](../RE-008-node115-error-ip/offline.log)
already labels the short and long fields there. This replay binds the RPC
arguments to each incoming tag and checks the reserve and return branches
in both writers.

## Observed paths

| Writer | Relative table | Field call | Callee | JNE destination | Closing call |
|---|---|---|---|---|---|
| 0x5a72eb0 | 0x939740 | 0x5a74636 | 0x4e1c250 | 0x5a747e1 | 0x5b2c010 |
| 0x25fbb90 | 0x5f0c44 | 0x25fd1d7 | 0x26310e0 | 0x25fd36d | 0x2317660 |

Of the 46 signed table entries in each writer, eight reach its listed
field call. Tags 4, 24, 28, 35, 36, 37 and 42 pass ECX=32 and ESI=66.
Tag 44 (`SignerNotValidator`) passes ECX=20 and ESI=42. Its jumps at
0x5a734e1 and 0x25fc170 bypass the longer setup but still reach the
same argument moves. In RPC, tag 37 joins tag 28 at 0x5a745bb for
the name length. [widths.log](widths.log) gives the selected entries and names.

The caller increments the saved enum pointer once and passes it in RDX.
R8 receives the saved writer. RPC keeps these in R14 and RBX respectively,
mempool in RBX and R14. RDI points to scratch at RSP. The short case
clears 16 bytes each at +26, +16 and +0, covering [0,42) with overlap.
The long case clears [0,64) and a final word at +64. This supports
a fixed-width hex field at enum+1 with capacity twice the width plus two,
consistent with the [separate helper comparison](../RE-008-node115-query-rows/).

Each arm has four capacity checks around the name. The verifier checks
both successors at each one by requiring the reserve path to reload the
length and jump to the exact fallthrough. Neither width is zero, so the
helper skips its empty case. Both helpers clear R8D and call through
slot 0x64e4d08, resolved by RELATIVE to 0x2eabb50. The first quote's reserve path saves and restores RDX
and RAX around the call. After the escape call and second quote, both
helpers zero EAX before returning. Thus on normal return the JNE in
each caller falls through to a one-byte `}` append. This conclusion
also covers both reserve checks in the helper.

## Limits and replay

The static predecessor search treats calls through panic slot 0x64df730
as non-returning and other calls as returning. Register preservation
assumes the x86-64 System V calling convention. The local branch checks
do not imply every combination occurs at runtime. Nominal payload types,
unwinding and the other field formats remain open. No additional byte
coverage or gate change. Next compare the integer arms at 40 and 41.

From repository root on macOS arm64 with Python 3.14.5, Capstone 5.0.7 (x86-64 detail mode) and the pinned FDE index, run

```sh
make fde-index
p=research/work-items/RE-001-node115-consensus-error-fields
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/widths.py" | diff -u "$p/widths.log" -
PYTHONPATH=tests python3 -B -m unittest test_error_field_widths_115
```

The node is read only as data. After digest checks the verifier flips
one low bit at a time in private copies of each writer pair, targeting
the pointer increment, short scratch store, width, join, reserve input,
indirect displacement and zero return. All fourteen must fail.
