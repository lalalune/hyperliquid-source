# RE-010 #3917: independent bridge head-writer call placement

Component: bridge ABI word encoding; dependency attribution: ethabi 18.0.0.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `d20a54271`, branch `codex/next-nine-32`.
Pre-commit main fetch succeeded at `5db0e5d1a`. Its bridge changes add the
previously reviewed token-normalization packet/module; they do not overlap this
head-call placement. The dependency window is unchanged. The digest-bound seed catalogue
contains no inferred-address candidates; authenticated FDEs supply the bounds.
New independently authored comparison/test harnesses use MIT; retained compiler
bytes preserve the original dependency provenance and licensing. No inferred
unlicensed source, target execution, request signing or broadcasts are used.

## Missing proof and result

The existing vendor census registered `0x169e5a0..0x169e649` as a complete
169-byte FDE with two masked relocation fields. The later
`RE-002-node115-rust-ethabi-encoding-bindings` packet mapped target operands by
reading those operands in the compared function. Neither supplies the held-out
placement below. Reviewed latest main, relevant bridge packets, byte-window
shard `dep-vendored-crates-01.json`, and previous worker branches including
`01a1a6f0e` (raw token writer) and `9055971ce` (normalization).
This packet neither repeats those semantic recoveries nor changes their files.

With **all 169 target bytes replaced by zeros before resolving either field**,
the retained compiler body becomes **169/169 raw equal** after two explicit ELF
relocation expressions. Before placement it is **161/169 raw equal**. No bytes
outside the two actual source relocation fields are changed; no normalization
masks, opcode transplantation, body truncation or padding are used. The scope
is one dependency function, not bridge, callee or whole-ELF identity. No registry
or gate change is requested; coordinator owns registration and full-suite checks.

## Original observations and independent edges

Addresses are ELF virtual addresses; the compared body is file offset
`0x169d5a0`. `records.json` retains the exact FDE/CIE/LSDA records and complete
body hashes for the head writer, byte padding, head/tail loop, raw writer and
word-vector growth helper. `observations.asm` contains the 169-byte head writer;
only two compact disjoint instruction anchors are retained in the records.
These are focused xrefs, not an exhaustive whole-program census.

| Source field | Relocation | Independently selected destination |
| --- | --- | --- |
| +38 | GOTPCREL, addend -4 | First call in padding FDE `0x169de60..0x169df77`, at `0x169de8a`, selects slot `0x64e2160`; ELF RELATIVE addend is `0x169c890`. Four disjoint raw-writer growth calls select the same slot. |
| +111 | PLT32, addend -4 | Tail dispatch table at `0x47b770`, class 2, selects `0x169e2ab`; its call at `0x169e2b3` resolves to raw writer `0x169df80`. |

Each field receives `destination + addend - (0x169e5a0 + field_offset)`.
The recursive call at `0x169e638` already targets the beginning of its own
compiler section and is not a relocation field. The source byte snapshot and
relocation list come from `RE-002-node115-vendor-census/census.json`, record 62,
with bytes at offset 18655 in `bodies.bin`. Its full source hash is
`4805908c4a0f8e7f941e4020ed341545459054a6eb3ae1b1b5e4da84c7fd86e9`.
The placed result is
`ba7129adf669b7ab83e3606f2fa326eeccdc0ec318fb53ce5f5ea1ff07aa076f`.
Source and placed snapshots are separately retained in hex.

The equivalence of the word-vector growth specialization across padding and
raw/head writers is an inference supported by element stride 32, capacity/len
checks and the shared slot. The raw-writer role is supported by the disjoint
tail-dispatch arm and its payload pointer load. Native growth/allocator code
identity remains open; these observations resolve call destinations, not the
transitive implementation or runtime loader outcome.

Head tags 2..4 append an offset as 28 zero bytes followed by four big-endian
bytes. Tag 0 forwards its payload pointer to the raw writer. Tag 1 traverses
32-byte normalized children, recursively passing offset zero. This is also
observed for a dynamic child supplied inside a static group, although ordinary
normalization should exclude that shape. Empty static groups append nothing.

## Fresh Rust comparison and controls

`head.rs` is a new independent five-arm comparison harness. Its raw-token
parameter is explicitly opaque: the extern Rust edge is an unresolved boundary,
not an implemented native token ABI. The object is never loaded. `check.rs`
links an authored spy for that edge and executes only authored code.

Two rustc builds produce identical objects and 169-byte function bodies, but
this fresh body is **only 6/169 raw equal** to the target. It uses four GOTPCREL
fields (including recursive dispatch) instead of the retained body's two fields.
`fresh.json` preserves every actual relocation and the complete object/body
hashes; `fresh.hex` retains the unmatched body. Equal extent is not equivalence.
The successful 169-byte placement uses the previously retained compiler output,
not this fresh candidate. Fresh reproduction of that exact optimization/linkage
context remains an explicit gap.

The replay checks 150 authored head cases across five classes, ten u32 offset
boundaries (including 0, 2^31 and 2^32-1), three vector capacities and a preserved
nonempty prefix. Nested static groups, empty groups and recursive offset zero
are checked. Three compiled mutants are rejected: little-endian offsets,
forwarded parent offsets and offsets written at the beginning of the word.
The placement verifier rejects 161 single-byte changes outside relocation
fields, each of two destinations shifted by +/-1, and a truncated source:
166 corruption/boundary controls. This is static comparison plus reconstruction
testing; no captured execution or differential runtime claim is made.

## Replay and verification

From repository root, with no arguments; only ignored `work/` output is written:

```sh
python3 research/work-items/RE-010-i3917-bridge-rebuild-head-call-binding/replay.py
make doctor verify > work/worker32-r9/doctor-verify.log 2>&1
make reproduce > work/worker32-r9/reproduce.log 2>&1
git diff --check
```

Linux x86-64, rustc 1.95.0 (`59807616e`, LLVM 22.1.2), Capstone 5.0.7,
pyelftools 0.33. Fresh builds are sequential, edition 2021, optimization 3,
with the repository prefix remapped to `.`. No dependency downloads or new
Cargo graphs. The original retained body's compiler context is documented in
the vendor census; it is not rebuilt here. `validation.txt` retains replay output.

Initial fresh test compilation failed because inner doc comments were included
with `include!`; converting them to ordinary comments fixed the harness. No
comparison conditions or expected facts were weakened. The packet replay, `make doctor verify`, `make reproduce`, and a second
no-argument replay in a relocated minimal tree all passed. The relocated tree
uses authenticated inputs and the same compiler hashes without absolute-path
snapshots. Coordinator retains full-suite/catalogue responsibility.

Remaining gaps: fresh raw-matching compiler reproduction, native token payload
ABI, transitive allocator/raw-writer implementation identity, unwinding/loader
behavior and whole-ELF identity. Next bounded task: reproduce the direct recursive
and raw-token call layout in a fresh licensed dependency build context.
