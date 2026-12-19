# RE-001 #3906 · Wide L1Map row promotions

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ea9be65410. Can the same compiler configuration reproduce the
ring-to-tree conversions reached by both 224-byte inserts and the
120-byte entry, including their exceptional exits?

## Observations

Each .text range is a complete FDE, with a single direct incoming call
in the E8/E9 scan. Addresses are ELF VAs, ends exclusive.

| Caller FDE and site | Promotion FDE | Row model | Raw equal | Outside relocations |
|---|---|---|---:|---:|
| 0x2dc7690 at 0x2dc77e6 | 0x23a1720..0x23a18ae | u64, Value | 364/398 | 362/362 |
| 0x2db8650 at 0x2db8784 | 0x23a6b40..0x23a6cd2 | u64, Annotation | 368/402 | 366/366 |
| 0x2dc7250 at 0x2dc73a6 | 0x23ad0f0..0x23ad27e | u64, Value | 364/398 | 362/362 |

The two 398-byte targets share one compiled STT_FUNC, stored once
in [bodies.bin](bodies.bin). The .text peer search finds exactly
these two for Value and only one for Annotation. The three physical
ranges have 1,096/1,198 equal bytes before linking and 1,090/1,090
outside 27 four-byte fields. Three relocation-qualified matches,
zero raw-identical and zero unmatched promotions. CFI programs and
all three 28-byte exception tables agree. Only rust-alloc dependency
credit is requested. No gate change.

[The verifier](census.py) checks the offset, kind, addend (-4),
call encoding and destination of every PLT32 and GOTPCREL operand.
The two Value sites differ in three destinations.

| Promotion | Vec collection | bulk_push | driftsort_main slot → FDE |
|---|---|---|---|
| 0x23a1720 | 0x23740b0 | 0x1ce1710 | 0x64e5230 → 0x4f43c30 |
| 0x23ad0f0 | 0x2359320 | 0x1d2bcd0 | 0x64e55d0 → 0x4f3ea50 |
| 0x23a6b40 | 0x235d330 | 0x1d03e90 | 0x64e53d8 → 0x4f3a2e0 |

The GOT checks use relative relocations. Each final call goes through
0x63f0a50 to the _Unwind_Resume JUMP_SLOT at 0x64ee178. Each comparison
rejects ±1-byte shifts and length changes, all one-bit mutations and
changes to each masked operand. [Records](census.json) preserve every
raw difference, target, helper comparison, unwind program and control.

## Interpretation and limits

The upstream rlib and downstream cdylib both instantiate collection
from VecDeque into BTreeMap. The downstream crate takes the addresses
of the FromIterator functions as well. [types.rs](types.rs) reuses
the MIT [insert model](../RE-001-foundation-insert-2dc7250/) and a
112-byte stand-in owning strings and a vector. [jem.rs](jem.rs) and
comparison routines come from the [nested-map promotion experiment](../RE-001-foundation-map-promotion/).
The model names and compiler options are witnesses. Neither the
application types nor the original build configuration are established.

With the default inliner, the Value and Annotation functions are 423
and 427 bytes. Their first differences from the qualifying builds
are at +0x177 and +0x17b in cleanup. Setting LLVM's inline threshold
to 400 removes 25 bytes in each, including the extra cleanup calls.
The shorter bodies retain a vector drop and resume the unwind.

The insertion sorts at 0x26c8a00 and 0x26d2c80 agree outside relocation
fields. In this build the Value and Annotation collectors measure
1035/993 and 586/1289 bytes (source/target), bulk push 3928/1791 and
3137/3368, and vector cleanup 238/211 and 299/95. These are independent
function comparisons. No transitive call or linked-image claim is made.
There are no non-call relocations or vtable operands in the three bodies.
Allocator internals, other data and whole-node identity remain open.
Next isolate the collector cleanup through 0x23740b0 and 0x2359320.

## Reproduce

Repository root, Linux x86-64 with CPUs 0–4, rustc 1.95.0, Python
3.12.3 with assertions, pyelftools 0.33 and Capstone 5.0.7. The
[build](build.sh) uses the sysroot only, ThinLTO and four downstream
units. Two fresh builds must agree on every downstream object hash.
Linking is disabled. No capture or probe runs.

```sh
set -eu
p=research/work-items/RE-001-foundation-wide-promotion
d=$(mktemp -d work/wide-promotion.XXXXXX)
bash "$p/build.sh" "$d"
python3 -B "$p/census.py" "$d" >"$d/offline.log"
cmp "$d/offline.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x23a1720 --stop-address=0x23a18ae artifacts/node/115/hl-node
```

The same census command with --write creates the archive. On a base
without these ranges, stage this packet and run
`python3 -B "$p/register.py"` followed by `make catalogue`.
