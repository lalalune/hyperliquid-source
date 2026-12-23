# RE-001 #3906 · Can the four scoped lock release frames be placed exactly?

Foundation utilities (`foundation`), Linux x86-64 node #115 only.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `ba795cb0008e1b81050d2b19c43dc3b44dfcd76b`.
MIT. Static comparison of four existing first-party functions.

**Result.** All four compiler FDEs and four reconstructed search entries
match at the observed layout, **224/224 bytes** with no masks. The
[release study](../RE-001-node115-foundation-lock-release/) left unwind
open. The [wave 2](../RE-001-i3906-foundation-relocations-wave2/) code
rows have seven surviving fields each. All four PCs occur under that packet
as `not-built` in the [bulk ledger](../RE-002-node115-unwind-comparison/open.tsv)
and are absent from its results. The seed list is empty. No selected interval
overlaps a registered data window. No registration, new code bytes or gate
change requested.

At the starting HEAD, ahead of both offline main refs, Foundation had
6,269 windows and 4,803,150 bytes. The checkout advanced during the task.
The pinned inputs were unchanged at `c46f43fc0e5afb0a7209083e0039c82aabd73194`.
The data registry added a serialization shard. Replay including the updated
registry gave identical records. No network, hosted PR query or submission.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0 installed,
Python 3.14.10, GNU binutils 2.47, Bash and taskset.

```sh
set -eu
p=research/work-items/RE-001-node115-i3906-pair-b
mkdir -p work/i3906-pair-b
export TMPDIR="$PWD/work/i3906-pair-b" LC_ALL=C CARGO_BUILD_JOBS=1
sha256sum artifacts/node/115/hl-node
sha256sum -c "$p/inputs.sha256"
bash "$p/build.sh"
python3 -B "$p/verify.py"
cmp work/i3906-pair-b/records.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[build.sh](build.sh) compiles the existing [LockId](../../../src/node115-base/src/lock_id.rs)
through [driver.rs](driver.rs) twice in fresh directories, one CPU at a time.
Only the sysroot is needed. No Cargo resolution or lockfile. Edition 2024,
optimization 3, overflow checks, 16-unit PIC rlib with embedded bitcode,
one-unit ThinLTO caller, saved objects and /usr/bin/true as linker. Neither
the capture nor a rebuilt program runs. The selected ET_REL files agree
byte for byte. [inputs.sha256](inputs.sha256) pins the external inputs.

## Evidence

Change types: non-ui

Test results: [Offline validation](validation.log) and [raw records](records.json)
include both builds, GNU frame interpretation, comparator results and controls.
The coordinator handles make doctor, verify, test and catalogue-check.

Proof of change: Each row below spans a complete 515-byte indexed range.
Addresses are ELF VAs with exclusive ends. The two unwind sections and
.rodata have VA equal to file offset. Subtract 0x1000 for .text.

| Release range | One incoming E8 | FDE | Header slot | Compiler → placed / 48 |
|---|---|---|---|---:|
| 0x156f3b0..0x156f5b3 | 0x154c254 | 0xcb8340 | 0xba43dc | 42 → 48 |
| 0x26e2610..0x26e2813 | 0x2a253c7 | 0xd45860 | 0xbd3d2c | 41 → 48 |
| 0x4787f20..0x4788123 | 0x4774e1b | 0xf0167c | 0xc4d484 | 41 → 48 |
| 0x4ecd950..0x4ecdb53 | 0x4fba10c | 0xf337f8 | 0xc5b304 | 41 → 48 |

Runtime logs: [validation.log](validation.log) records the offline replay.
[verify.py](verify.py) checks ten calls by disassembling one full caller
per copy, then binds Pop::drop through its STT_FUNC hash, relocation list,
registered source chain and target hashes. The unplaced code has 1,765/2,060
equal bytes and 1,760/1,760 equal outside 18 fields per function. Each field
covers four bytes, plus three opcode bytes for the checked GOTTPOFF relaxation
at +32. Existing wave 2 placement gives 1,952/2,060. Both comparisons have
four relocation-qualified bodies, zero raw-identical and zero unmatched.

## Implementation and comparison

The sole input FDE relocation at +8 is PC32 with zero addend to Pop::drop.
The shared 24-byte zR CIE equals the first CIE at 0xca6ed8. No personality
or LSDA appears. Using each predecessor PC, the verifier takes its FDE end
as F and requires the next neighbor after the selected row to begin at F+48.
The selected header pair supplies neither placement value. Write F+4−CIE at
+4 and PC−(F+8) at +8. All other bytes, including the two terminal zeros,
come directly from the object. With H = 0xb9ea40 the header encodes signed
PC−H and F−H. This gives 165/192 before placement, 192/192 after and 32/32
for the header. Shared CIE bytes are excluded.

At +0xa the pushes of R14 and RBX and 184-byte stack allocation give a
canonical frame address of RSP+208. The unwind program records RBX at
CFA−24 and R14 at CFA−16. The return at +0x1f5 has CFA = RSP+8. The
following borrow-error block restores the RSP+208 rule at +0x1f6.
A direct single-unit build gives a 507-byte function. After the same
placement its FDE differs at bytes 12, 13 (0x1fb versus 0x203) and 32
(advance 0x1e0 versus 0x1e8) in all four copies. The first control check
omitted the high byte of the range. The raw comparison exposed it and
the final check requires all three differences. All 1,792 individual
bit flips, twelve PC/CIE/index redirects and twelve one-byte data shifts fail.

## Results and limitations

The three compiler PC32 references at +266, +333 and +476 corroborate
six previously observed objects (130 distinct bytes). The 19-byte path
at 0x444a53 and 67-byte template at 0x43cae9 are shared. The 11-byte
message occurs at 0x467870, 0x5f4303, 0x7e1ca1 and 0x918806. Their
addresses come from measured LEAs and prior bindings. This check earns
no independent operand placement credit.

The result depends on the observed neighboring frame order, PC assignments
and shared CIE placement. It establishes no original private type, complete
link layout, transitive helper closure, runtime behavior or component identity.
Next, can a separate TLS initialization caller predict the destructor
reference at +80 for each release without reading its displacement?
