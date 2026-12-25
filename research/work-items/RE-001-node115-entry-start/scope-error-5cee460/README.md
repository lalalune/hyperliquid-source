# RE-001 #3929 / Which error does an interrupted diagnostic release?

Node runtime to foundation, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 222005b74705fb0168d685e548a49d5494a5edfb. Independent MIT error.rs
uses the licensed Rust 1.95.0 std (59807616e, LLVM 22.1.2). No Cargo graph.

## Reproduce

From the repository root with Python 3.12, Capstone 5.0.7, pyelftools 0.33,
GNU readelf 2.42, rustc x86_64-unknown-linux-gnu and work/ present.

~~~sh
p=research/work-items/RE-001-node115-entry-start/scope-error-5cee460
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" >work/error.log && cmp work/error.log "$p/offline.txt"
~~~

## Evidence

Change types: non-ui
Test results: four double builds, 539 one-bit controls and 12 synthetic
replacement cases passed. Only the independent rustc --edition=2021 --test
error.rs fixture executes, using the host allocator.
Runtime logs: offline.txt records ELF VAs, FDEs, catalogue hashes, bytes,
compiler options and references via sibling scope-release-5ce8660/replay.py.
Proof of change: scope-stderr-5cf3090 stopped at two distinct drop calls.
The two wave20 dependency labels alone leave the argument convention open.

In write_str and write_char the errno block at 0x5cf3100 and 0x5cf18b0
respectively packs (errno << 32) | 2, stores it at RSP+16 or RSP+32
after a discriminant of 1, and compares errno with 4. On equality R12
passes that word's address. At 0x5cee468 the initial load therefore sees
tag 2 and exits at 0x5cee47d without a callback or deallocation.
The retry preserves the remaining count. At 0x5cf3147 and 0x5cf18f8
the argument instead holds the old nonzero adapter word from +8.
Its low bits are tested directly. Both writers store the new error even
on the landing path before resuming unwind.

## Implementation and comparison

Address-taking via DESTROY reproduces the pointer ABI. Direct uses alone
produce the value ABI. This is a sufficient compiler context, with no
claim about original source types or flags. The independent allocator
probe models the release argument only. Allocation is an unresolved
external and the object is never linked or run.

| Complete FDE start | Default object length | Tuned raw equal | Placed equal | LSDA VA |
|---|---:|---:|---:|---|
| 0x5cee460 | 173 | 194/209 | 209/209 | 0x403d18 |
| 0x5cf1a20 | 170 | 191/206 | 206/206 | 0x404048 |

Default builds have unequal extents. Raising LLVM inline-cold-callsite-threshold
to 500 inlines the cold release. Each object uses four GOTPCREL fields
to 0x64df4a0 (RELATIVE 0x635de30) and one PLT32 to 0x63f0a50
(_Unwind_Resume@GCC_3.0). Placement uses known target destinations minus
field VA minus four, no masks. Both 16-byte exception tables including
padding match via signed PC-relative FDE augmentation pointers.

Only tag 1 enters custom disposal. The payload and table live at word-1
and word+7. A nonnull destructor runs first. On return or unwind
(0x5cee4ea or 0x5cf1aa7), a nonzero payload size triggers release with
log2 alignment when alignment exceeds size or 16, otherwise zero.
The outer 24-byte allocation is always released on these paths.

## Results and limitations

No registration or gate requested. Both bodies overlap rust-core windows.
The actual dynamic payload type, allocator internals and full writer
identity remain open. Next test the two writer landing pads against
their own exception tables and a split-ABI Rust candidate.
