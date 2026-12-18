# RE-001 #3906 · Two-bound cursor ranges

Foundation, Linux x86-64 hl-node #115, ELF VAs. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8fd44d014f. The foundation mapped inventory brackets both constructors.
Can the range implementation explain both cursor walks and both pairs of
partition helpers? Static evidence only. No gate change.

## Evidence

At 0x2be83ae and 0x54bfe87 the callers in 0x2bdf8f0 and 0x54b66b0
supply tag 1, then tag 2 at the second bound. Calls at 0x2be83c8 and
0x54bfea1 reach the two constructors below. Calls 45 bytes later reach
the inclusive prefixes at 0x2dbda10 and 0x4dce210. This resolves the
first half of the [begin-block walk](../RE-008-begin-block-cursor-115)
as strictly after the cursor. See census.json for the caller bytes.

| FDE (exclusive end) | Role | Raw | Outside fields |
| --- | --- | ---: | ---: |
| 0x2dbd7c0..0x2dbda01 | range | 541/577 | 541/541 |
| 0x24c4480..0x24c4613 | inclusive | 383/403 | 383/383 |
| 0x24c4df0..0x24c4f84 | strict | 384/404 | 384/384 |
| 0x4dcdfc0..0x4dce201 | range | 545/577 | 541/541 |
| 0x57f3230..0x57f33f2 | inclusive | 435/450 | 430/430 |
| 0x57f2990..0x57f2b4f | strict | 432/447 | 427/427 |

Both constructors read tags at +0 and +21 of the bounds. The excluded
pair reaches memcmp at code offset +0x80 and only continues on negative.
Other bounded pairs at +0xb0 return empty for positive. Unbounded starts
bypass the key comparison. The minimum signed capacity selects the tree,
with a separate null-root path. In compact storage the excluded start
and included end count keys less than or equal to the bound (setle).
The other two searches use the sign bit of memcmp (shr by 31). Each
helper checks 20 bytes and handles both parts of a wrapped deque.
At +0x187 equal partition indices still build tag 1 with empty spans.
Reversed indices go to tag 0 at +0x189. End beyond length reaches
slice_index_fail through 0x64df570. Tree results have tag 2.

## Implementation and comparison

The [previous probe](../RE-001-foundation-range-2dbda10) reported 563/577
bytes in length and a 450/403 helper miss. This probe reuses its MIT
layout and the [priority range method](../RE-006-priority-range-2dbd590).
The separate map module, direct generic use and wrapper retain a range
symbol. Two codegen units reproduce the lower partitions, six the upper.
The identical constructor bytes occupy one slot in bodies.bin. Both
placements independently resolve all five PLT32 calls to same-build
functions, including the paired partition aliases. The 80-byte tuple
uses a seven-word value witness. Exact Rust type and source syntax remain open.

Six full FDEs, five distinct source bodies, zero whole raw matches,
2,720/2,858 raw and 2,706/2,706 outside 38 four-byte RELA fields.
Only the two constructors are first-party. Four partitions are rust-alloc.
The two previously registered 2,248-byte tree searches at 0x1d66e50
and 0x4d39620 each reproduce 2,132 raw bytes and all bytes after binding.
They receive no new credit. For each search check the two diagnostics,
source Locations, four jump tables (16 slots total), panic_fmt and memcmp.
CIE and CFI agree allowing trailing zero CFI padding and resolving frame
references separately. No LSDA. No vtable operand in these bodies.

Target bindings are observed inputs. Applying S+A-P reproduces all bytes
in memory. Registry sources remain unplaced. Reject both shifted windows
and every single low-bit mutation in the six bodies, including mutations
inside the fields via the bound comparison. The strict and inclusive
extents differ in each build. Transitive panic code, external memcmp,
link layout, other callers and full component denominator remain open.
Next identify the 56-byte payload through the iterator consumers.

## Reproduce

From the repository root with work/ available, use Python 3.12, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0 with std only. check.py invokes
the flags in offline.log with -Ccodegen-units=2 and =6 twice each in
fresh directories. No linking, Cargo dependencies or execution of probes.

```sh
w=research/work-items/RE-001-node115-range-2dbd7c0
python3 -B "$w/check.py" >work/range-replay.log
cmp "$w/offline.log" work/range-replay.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$w" --verify
(cd "$w" && sha256sum -c MANIFEST.sha256)
```

Initial generation adds --write to check.py and --register to census.py,
then runs make catalogue.
