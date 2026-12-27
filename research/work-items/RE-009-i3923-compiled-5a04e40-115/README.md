# RE-009 #3923 · apply_block return flag · Linux x86-64 #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Main `8bf9867cbffe32a5f335b85e251438a00fc1a71a`. Only files in this packet change.

[changed.rs](changed.rs) reverses the operands of Option<u64> inequality
in the [complete wrapper](../RE-009-i3923-apply-block-pair-115/apply.rs).
Both builds use the same allocator probe, unresolved calls and compiler flags.
The archived compact and expanded sections reproduce exactly before the edit.

| Layout | Target interval after post | Equal bytes before → after | Full sizes target / before / after |
|---|---|---|---|
| Compact | [0x5a05fce,0x5a06001) through OR | 40 → 46 of 51 | 6072 / 6470 / 6470 |
| Expanded | [0x5a077e6,0x5a07812) through SETNE | 38 → 39 of 44 | 6326 / 6653 / 6640 |

The post call anchors each comparison independently. No masks or relocation
fields in these intervals. Expanded timing checks separate SETNE from OR,
so its interval ends before the first timing check. See [baseline.log](baseline.log)
and [candidate.log](candidate.log) for raw bytes and zero-based differences.

Compact changes eight bytes in the entire section, all in this interval,
with identical relocation records. Seven differences disappear and one
appears. RCX now holds the state pointer, EDX the fresh tag and RAX the
saved tag then payload. TEST and OR match. Four stack displacement bytes
and the CMP opcode differ. The compiler compares memory against RAX,
the target RAX against memory. SETNE ignores operand order. Expanded also
reverses CMP, rematerializes the timing sentinel and changes code outside
the interval. No inference about original source order. An explicit
is_some conjunction and fallback OR trial widened the fresh tag load
to 64 bits and reversed TEST, so was dropped.

## Reproduce from this directory

Use Python 3.12.14, Capstone 5.0.7, pyelftools 0.33 and rustc +1.95.0
(59807616e) with x86_64-unknown-linux-gnu installed. Bash or zsh, offline.

```sh
set -o pipefail
shasum -a 256 -c MANIFEST.sha256
python3 -IB compare.py | diff -u <(cat baseline.log candidate.log) -
```

Optional positional arguments are the repository root and the directory of
the [flag replay](../RE-009-i3923-115-5a04e40/replay.py). Only unlinked
objects are built. The pair verifier rejects both new sections at
`freeze comparison` because it expects a trailing memory operand.
The local projection accepts the exact memory-first CMP as well, preserving
the original failure check. The replay reads MOVABS as MOV with unsigned
immediate at the two new sentinel loads. Neither adaptation changes bytes.

Each build preserves 21/25 selected calls, 44/56 projected edges and
249-byte store coverage. The candidate passes 36 compact and 72 expanded
flag cases. Inverting SETNE fails 25 and 50, clobbering BL across stage
four fails 36. The suffix replay assumes intact entry spills, valid tags
and normal post return. No catch-up claim, helper or ABI proof, full
unwind, data, linked or whole-function match. Both extent mismatches
remain. No byte credit, registration or gate changes.
