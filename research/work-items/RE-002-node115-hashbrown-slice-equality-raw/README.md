# RE-002. Rust slice equality over 22-byte rows

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Three complete .text FDEs match the unmodified 93-byte rustc 1.95.0
`core::slice::cmp::SlicePartialEq::equal_same_length` function for
the [Record projection](slice.rs). Each SHA-256 is
`8c69636c3c204320c99457e6fa68bde89ccdeaa0f9372934dc12bac0c251f00e`.
These are 279/279 raw bytes with zero relocation fields or masks.

| FDE | Tail jumps from callers |
| --- | --- |
| 0x2e2fad0 | 0x26f825a, 0x293a45a |
| 0x46f31b0 | 0x37b9df5, 0x3d2a7ef |
| 0x54294a0 | 0x4e0a2bf, 0x4ef657f |

Each caller compares the two lengths at offset 24 and loads the
pointers at offset 16 on the equal path. The [replay](rebuild.py)
checks those instructions and the complete caller hashes. The helper
returns true for zero length. Per row it checks the first two bytes
separately, compares the next sixteen and four with SIMD instructions
and advances both pointers by 22.

The [vote-action projection](../RE-001-node115-alt-vote-ordering/src/action.rs)
suggested a tag, a 20-byte address and a bool. The [probe](slice.rs)
compiles an independent shape using standard Rust. Its enum creates
several uses of slice equality so the generic helper survives as a
standalone function. The matches establish the generic implementation
and layout. They do not uniquely identify the action type or callers.

All [candidates](candidates.bin) are complete STT_FUNC sections.
Shortening the array to 19 bytes yields a different 93-byte helper,
first differing at offset 41. Preserving declaration order through
repr(C) yields 103 bytes. Neither alternate matches any entire .text
FDE of its length. Every single-bit change and both one-byte extent
changes to the selected body fail. See [records](records.json).

## Offline proof

The [log](offline.log) records two fresh compiler builds using
rustc 1.95.0, pyelftools 0.33 and Capstone 5.0.7. No node execution.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-slice-equality-raw
(cd "$d" && sha256sum -c MANIFEST.sha256)
mkdir -p work
for run in one two; do
    root=$(mktemp -d "$PWD/work/slice-equality-$run.XXXXXXXX")
    python3 -B "$d/rebuild.py" "$root/probe"
done
```
