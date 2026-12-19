# RE-001 #3906 · Seven deque collections in the foundation allocation range

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
These seven leads in the foundation inventory have callers attributed to
first-party code. Can standard Rust allocation code account for their
entire extents, including cleanup? Base 1dbda9dbdd.

## Observations

Each interval below is a complete .text FDE, end exclusive. Each has
one incoming direct call at caller +44 in the .text E8/E9 scan. Each
independent object defines the corresponding Vec::from_iter specialization
for vec_deque::IntoIter. The [records](census.json) preserve FDEs, calls,
individual operands, raw differences, cleanup comparisons and all layout
peers. [bodies.bin](bodies.bin) contains unmodified STT_FUNC bytes.

| FDE | Caller at site | Stride | Raw equal | Outside operands | Deque or slice drop | Vector drop |
|---|---|---:|---:|---:|---|---|
| 0x234e000..0x234e494 | 0x23b5020 at 0x23b504c | 96 | 1119/1172 | 1116/1116 | 0x25006c0 | 0x23039b0 |
| 0x2353f10..0x23543e1 | 0x23a6010 at 0x23a603c | 112 | 1179/1233 | 1177/1177 | 0x24fd330 | 0x23073b0 |
| 0x2359970..0x2359e04 | 0x239f4d0 at 0x239f4fc | 96 | 1119/1172 | 1116/1116 | 0x24ff0b0 | 0x2303d40 |
| 0x236c270..0x236c701 | 0x23a0af0 at 0x23a0b1c | 248 | 1083/1169 | 1077/1077 | 0x24acd80 | 0x2303840 |
| 0x23718d0..0x2371d9f | 0x23ab0b0 at 0x23ab0dc | 104 | 1177/1231 | 1175/1175 | 0x24fb630 | 0x2300520 |
| 0x23762f0..0x23766cb | 0x23b8800 at 0x23b882c | 208 | 921/987 | 919/919 | 0x24fe6e0 | 0x2314a60 |
| 0x237cd20..0x237d107 | 0x23b8640 at 0x23b866c | 168 | 934/999 | 931/931 | 0x2501550 | 0x22f9590 |

The seven target extents total 7,963 bytes. There are six distinct
compiled bodies totaling 6,791 bytes. The two 96-byte cases share one
source interval. They have different callers and different pairs of
cleanup targets. Their deque destructors also call different functions
at 0x250073f → 0x24a9b70 and 0x24ff12f → 0x24aa210. Both callers
were independently reproduced as BTreeMap::from_iter in the
[drop layouts packet](../RE-002-node115-alloc-p03-drop-layouts/).
The other three 96-byte peers and two 112-byte peers are excluded.

## Comparison and controls

The [build](build.sh) instantiates the MIT
[ring row probe](../RE-002-node115-alloc-ring-row-units/probe.rs)
with three codegen units per independent crate. Two clean builds give
the same 21 probe objects. For String keys the extra other_tree root
is omitted. The layouts use a String and 72 bytes with drop, an owning
112-byte record containing two maps, a 32-byte prefix before a dropped
72-byte field, and opaque dropped records of 208 and 168 bytes.
For the 248-byte row the probe uses a word followed by two opaque
values with destructors and an LLVM inline threshold of 225.
Unit keys let the value model an entire row. These are layout witnesses.
Key identity, nested types and the original build graph remain unknown.

Across the target intervals 7,532 bytes agree raw. All 7,511 bytes
outside 113 four-byte object relocation fields agree. Zero raw-equal
functions. Every PLT32 and GOTPCREL addend is -4. Each symbol has one
destination per crate. The verifier checks all destinations, including
the memcpy GLOB_DAT slot at 0x64df508 and _Unwind_Resume JUMP_SLOT
at 0x64ee178. The 208- and 168-byte cases load memcpy into r12 and
r15 as well as calling through that slot directly. CFI instructions
and 316 bytes of LSDA agree. Each one-byte shift, length change by
one, single-bit mutation (63,704 total), operand redirect and differing
peer destination must fail the complete check.

The 112-byte case shares vector cleanup 0x23073b0 with the
[B-tree collection](../RE-001-foundation-tree-collect/) at 0x2375bf0.
A control splits the first six words into the key. It gives identical
1,233 bytes and the same LSDA, but the deque destructor is 278 bytes
against 262 and the vector cleanup differs even outside operands.
Keeping the row together reproduces both helper bodies outside operands.

In the 248-byte case the iterator cleanup issues six calls to
0x24acd80 across normal and unwind paths. It loads memcpy into r13
and rbx. The probe emits a 167-byte slice release against 311 bytes.
The [server votes packet](../RE-008-node115-server-votes/) separately
reproduced this helper with a 20-byte key and a nested map. The
target calls 0x2448aa0 at 0x24ace66. This link alone cannot establish
the original caller type.

All six deque destructors and six vector cleanups match outside
their own relocation fields. The 104-byte case emits 172 bytes for
the 86-byte 0x2300520, which calls 0x2326b60 at 0x2300527. The latter
contains an element loop. Helper comparisons are secondary checks.
Transitive helper relocations, opaque drops, other indirect calls,
allocator internals, data, original types, final link placement and
whole-ELF identity remain open. Only the seven rust-alloc dependency
extents are registered. No first-party or gate credit.

## Reproduce

From the repository root on x86-64 Linux, CPUs 0–4, rustc 1.95.0,
Python 3.12.3 with assertions, pyelftools 0.33 and Capstone 5.0.7.
Static compilation and ELF reads only. The probe and captured node
are never executed.

```sh
set -eu
p=research/work-items/RE-001-foundation-deque-collect
d=$(mktemp -d work/deque-collect.XXXXXX)
bash "$p/build.sh" "$d"
python3 -B "$p/census.py" "$d" >"$d/offline.log"
cmp "$d/offline.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x23762f0 --stop-address=0x23766cb artifacts/node/115/hl-node
readelf -rW artifacts/node/115/hl-node | grep -E '64df508|64ee178'
```

The original capture used the census command with `--write`.
On a base without these windows, `python3 -B "$p/register.py"`
uses register_census_delta and moves only this delta to
dep-rust-alloc-02.json. Then run `make catalogue`.
