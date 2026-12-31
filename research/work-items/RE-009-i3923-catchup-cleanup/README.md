# RE-009 #3923 · History cleanup in the node #115 catch-up selector

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `abci`. Base [041840c8b](https://github.com/lalalune/hyperliquid-source/commit/041840c8b72c7684e811fa7f2f22db0c972db2e3).
Target addresses are ELF VAs. Compiler locations are section offsets.

## New comparison with both history transfers

The [selector and maintenance comparison](layout.md) retains the
two experiments below. A third Rust projection is 48 bytes short.
A separate compiler-assisted schedule produces 8,099 bytes with
7,328 raw equal and all 7,303 outside compiler fields equal. All
27 exception regions and the call-frame program agree. The build
also reaches the maintenance thread and storage owner destructors
through its own symbols. The [wider table](functions.tsv) includes
22 differing bodies. This is an unplaced comparison. The registry
and all acceptance gates stay unchanged.

## Which calls have the same exception coverage?

The [registered candidate](../RE-009-i3923-catchup-selector-115/README.md)
selects the 50th item from the back of each history. Its 8,099 bytes
equal the length of the function at 0x2d25620..0x2d275c3, FDE 0x119bd3c.
The earlier 170-call exception comparison used explicit iteration
steps. This packet measures the natural iterator builds separately.

[compare.py](compare.py) builds the registered source and checks its
complete object body and 203 relocation records against the archive.
It then builds a second source with the original history probe's
`iter().rev().nth(49)` inside an `if let Some((&k, _))`. Both retain
the previous separate assignment paths, forced map drop inlining,
thread handling and split-spill setting. Neither supplies counts for
inline iterator steps. These compiler settings are experimental inputs.

| Function | Bytes | Instructions | Calls | Exception regions | Call classifications agreeing | Call positions that changed family |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| #115 | 8,099 | 1,688 | 170 | 27 | Reference | Reference |
| Registered nth_back | 8,099 | 1,699 | 170 | 27 | 168 | 4 |
| Reverse iterator with if let | 8,072 | 1,687 | 170 | 27 | 170 | 0 |

A classification pairs calls by family and occurrence. It compares the
action and the rank of the landing pad in address order, distinguishing
an uncovered site from an explicit zero destination. The existing
[call families](../RE-009-i3923-catchup-selector-115/sites.py) group
related helpers. The two L1 iterator implementations supply the step
role here. Their 45 and 46 calls stay separate from the nine direct
tree calls. Both versions retain all 91 near conditional exits.

The registered build transposes the tree drop and buffer release at
zero-based call positions 60 and 64, then 137 and 141. The two
classification differences belong to `_rjem_sdallocx`.

| Release occurrence | Node offset and classification | Registered | Reverse iterator |
| --- | --- | --- | --- |
| 2 | +0xc6c, pad 13 | +0xbbf, zero destination | +0xc40, pad 13 |
| 5 | +0x19e4, uncovered | +0x1951, pad 12 | +0x19de, uncovered |

The nonzero pad ranks here carry action zero. Matching these ranks
does not prove equality of the complete exception table, callee
addresses, register allocation or generated code.

## Check the transfers themselves

The [history unwind model](../RE-009-i3923-pair23-B-history-unwind/verify.py)
tracks the four words installed after collection, promotion and split
for the raw history at +0x400 and linked history at +0x3e0. The new
comparison checks those six replacements independently in each object.
It invalidates drain scratch, checks the normal loop exit, verifies
the split destructor argument at map +8 and follows each exceptional
exit through the stores and on to the resume call.

| History | Node landing pads in replacement order | Reverse iterator landing pads |
| --- | --- | --- |
| Raw | 0x2d274d3, 0x2d2745f, 0x2d273b2 | +0x1ea2, +0x1e2a, +0x1d7d |
| Linked | 0x2d2749a, 0x2d273fa, 0x2d27387 | +0x1e67, +0x1dcc, +0x1d50 |

The node saves the exception from rax in r12. Both natural builds
use r15. Each register is checked explicitly through the final move
into rdi. Following both branch successors gives one route for each
raw replacement and four per linked replacement. All 15 sequences of
release, payload drop and resume calls agree by family and occurrence.
The traversal assumes normal returns from cleanup callees and makes
no claim that every combination of branch inputs is reachable.

[Compiler data](compiler.json) holds the registered build's exception
rows followed by the alternate unplaced section, fields and rows.
[The comparison](records.json) includes the instruction counts, raw hashes,
call differences and individual cleanup routes. The registered source
agrees at only 764 equal offsets. The alternate agrees at 818 positions
within the common extent and is 27 bytes short. Neither result
establishes identity. No bytes are placed or counted as a new window.
The first register choice in the registered body still differs at +0x11.

## Reproduce

Use Linux x86-64, Rust 1.95.0, Python 3.12, Capstone 5 and pyelftools
0.33 with the pinned capture present. From the repository root run

```sh
p=research/work-items/RE-009-i3923-catchup-cleanup
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
unshare -Urn python3 -B "$p/compare.py"
unshare -Urn python3 -B "$p/compare.py" --rebuild
```

The second command with Python compiles both versions twice in fresh
directories using the [existing compiler driver](../RE-009-i3923-catchup-selector-115/build.py).
The script reads the capture and compiler objects as data only.
[Offline results](offline.log) include changes to a saved exception,
a replacement destination, the resume register and one deallocation
action. The next comparison should explain the remaining layout
difference while preserving both history transfers.
