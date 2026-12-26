# The history collector at 0x235f5f0

RE-001 #3929, consensus. Linux x86-64 node #115. Target addresses
are ELF virtual addresses. Source offsets start at the object symbol.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [selector study](README.md) left the collector open. A single build
of [over.rs](over.rs) produces a borrowed iterator, its filter_map
closure and three matching helper layouts. The collector uses 793 bytes
against 812 in node #115. The two decodings both have 186 instructions.
The extra 19 bytes come from stack addressing (+19), a different
encoding of the reserve argument (+2), branches (+1) and alignment
NOPs (−3). This is a structural comparison only. No registry change.
Next compare the separate producer and iterator of 0x237b1c0.

## What the build tests

The model reuses the selector's 20-byte keys and three-word payloads.
Its table has an opaque trailing word, giving a 40-byte value at +24
in a 64-byte input row. The 72-byte borrowed iterator advances two
deque spans or calls a tree iterator. An eight-byte closure capture
follows it. Both iteration loops pass a key and a table to the same
compiled FnMut body. A null at option+24 retries, while a hit retains
the key and a payload reference. The initial allocation requests 128
bytes for four 32-byte rows. The reserve call passes count 1, alignment
8 and element size 32. The cleanup shifts capacity by five before
sized deallocation.

In this model the closure itself reproduces the 561-byte source hash
from [comparison.json](comparison.json). The same objects supply
the 534-byte tree advance and the 142-byte reserve helper. All three
match outside their own object relocation fields. The tree advance has
different trailing CFA padding. Helper destinations below these three
functions are outside this check. Their earlier placements include
node115-rsc-238ecb0 and node115-coll-w12-231e050. An explicit no-inline
boundary for tree advancement keeps both loops from absorbing that
helper. Compilation without it also produced longer collectors with
inlined traversal. This experiment cannot identify the original types,
compiler partitioning or contents of the trailing word.

## Instruction and unwind checks

[collect.log](collect.log) records source offset, compiler bytes, node
VA, linked bytes and comparison rule for every instruction pair.
[collect.json](collect.json) retains compiler text, symbols, RELA,
helper hashes and unwind inputs. [collect.py](collect.py) compares 95
instructions literally. For 51 stack references it checks the width,
operation, registers and other operands under the following layout.
Offsets from the adjusted stack pointer are hexadecimal.

| Value | Probe | Node |
| --- | ---: | ---: |
| Vec, cached data pointer, result pointer | 0, 18, 20 | 8, 20, 28 |
| First capture reference, option, saved key | 80, 30, a0 | 30, 80, 50 |
| Iterator copy and its capture reference | 30, 28 | 80, 78 |
| Subsequent option and saved key | 80, c0 | 50, 30 |

The mapping changes after the first accepted row has been written,
at probe offset 0x11f. The first option storage is then reused for
the iterator copy. The capture address inside that copy is +72 in
both layouts. At probe +0x269 the separate receiver check compares
`mov rdi,rsp` with `lea rdi,[rsp+8]` at 0x235f86e. Both form the
address of the local Vec. Five NOPs are checked as padding.

The remaining 25 branches preserve their conditions and point at
corresponding instructions. All nine calls use source relocations
with zero placeholders and addend −4. Direct calls bind the defined
symbols or the resume stub. Indirect calls bind the specific slot
and RELATIVE addend. The four LSDA ranges and landing pads follow
the instruction correspondence, including the two distinct cleanup
entries. Re-encoding the site tables checks both raw LSDAs. The CIE
and personality agree. The CFA check translates the long advance
through the stack restore and ignores trailing zero padding.

The [six-copy study](../RE-002-node115-i11364-pair-b/README.md) distinguishes
the calls at 0x2cfb4b0 and 0x2cfc420. The latter reaches **0x237b1c0**,
the [begin-block](../RE-010-i3919-exchange-begin-block-l1map-collect/README.md)
control. That 1,572-byte body calls 0x2445350 and has no direct call
to 0x292dff0. Its implementation remains open. Neither collector has
an exact byte result here.

## Replay

From repository root at e558ef9e57044b574eaedf34351c5647cdc0fb97,
with the pinned node ELF, Python 3.14.5, Capstone 5.0.7 and rustc
1.95.0 with the x86_64-unknown-linux-gnu target. Repeated builds on
macOS arm64 reproduced both files. The script stages the in-tree
l1_map.rs in a temporary directory and saves ThinLTO objects with
a no-op linker. Neither the node nor probe code executes.

```sh
p=research/work-items/RE-001-node115-history-selector
python3 -B "$p/collect.py"
python3 -B -m unittest discover -s tests -p 'test_history_collect_115.py'
```

The build-free tests replay the trace and challenge every branch and
call displacement, stack locations, stride, symbol identity, an
allocator slot and a landing pad. Use the script's `--write` only to
regenerate the two local evidence files.
