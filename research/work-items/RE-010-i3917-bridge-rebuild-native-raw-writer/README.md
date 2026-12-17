# RE-010 #3917: native raw-token writer with linked dynamic framing

Component: bridge request ABI / word encoding; dependency role: ethabi encoding.
Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision and exact focused catalogue/seed records are in `inputs.json`.
Claim: new independently authored MIT native-layout Rust candidate and measured
complete-function mismatch. No first-party byte-coverage or gate credit.

## Distinct gap

The prior token-word-writer packet implements a safe enum, callback and Result
error. Its README leaves native descriptors and dynamic-tail integration open.
This packet closes those two implementation gaps for an authored fixture:
`raw_words` consumes the 40-byte descriptor directly, preserves borrowed input,
and links the already independently authored dynamic-tail implementation as a
real Rust library. It has no callback parameter and unwinds for compound tags.
The old semantic implementation and evidence are unchanged. This is not the
previous tail-dispatch recovery at `0x169e1d0`, nor a replacement for that work.

All changes are new packet files. Existing crate roots and prior packet sources
are manifest-pinned; none is modified. The only reused implementation is the
exact MIT dynamic-tail source pinned in `inputs.json`. Its own allocator/build
context remains a distinct obligation. The scoped catalogue snapshot contains
no registered raw-writer comparison; neighboring dependency comparisons are
retained as context, not claimed as new recoveries. Source spellings are original;
no vendor or inferred proprietary source is copied.

## Evidence and ABI

Coordinates are ELF VAs; file offset of the complete writer is `0x169cf80`.
`records.json` authenticates FDE `0x169df80..0x169e1c4` (580 bytes), complete
instruction decoding/CFG edges, the seven-entry dispatch table, two caller edges,
and all RIP-relative data/call references. `observations.asm` is only this FDE.
The six focused FDE records and body hashes include the dynamic helper, callers,
word-vector growth and the formatter; no broad dump is required.

The new source explicitly realizes the previously observed input registers:
RDI is the word-vector address, RSI the borrowed descriptor address. It reads
address bytes at +1..+21, limbs at +8/+16/+24/+32, and byte-slice pointer/count
at +16/+24. The fixture checks actual compiler Vec capacity/pointer/length at
+0/+8/+16 and RawToken size/alignment 40/8. Initialized unused descriptor bytes
are poisoned in multiple ways and must not affect output. Input bytes, descriptor
bytes and enclosing guard words must remain unchanged.

The dynamic branch forwards to the linked helper with Vec/pointer/count ABI.
The target tail jump is `0x169dfcf -> 0x169de60`; incoming writer edges are
`0x169e2b3` and `0x169e60e`. The full source body retains all raw-tag branches,
including the no-output compound failure path. Failure formatting is deliberately
a new diagnostic: target formatter `0x169d4d0`, native message/Location data,
and panic ABI identity remain open. No invalid pointer is dereferenced in tests.

## Fresh compiler comparison and dependency analysis

Two sequential rustc 1.95.0 builds produce identical complete writer objects
and identical dependency archives. Flags are edition 2021, opt-level 3,
overflow-checks=yes, and checkout-prefix remapping; replay contains exact commands.
No Cargo registry, machine-specific Cargo path, network, or target execution is
needed. `fresh.hex` is the unchanged 532-byte compiler-produced writer; the
complete target is 580 bytes. **Extent mismatch: no aligned-byte denominator,
masks, trimming, padding, relocation placement or identity claim.**

`results.json` records every one of the writer's 12 ELF RELA entries and its
complete branch/call list. Four GOTPCREL fields refer to source RawVec growth;
the target's corresponding four calls share slot `0x64e2160 -> 0x169c890`.
The source's dynamic-helper GOT edge names the actual linked library function;
the target uses a direct relative tail jump. The source and target both have
memcpy and slice-failure roles, but Location records differ. The remaining
fields cover jump-table data and panic message/Location/panic_fmt. The source
omits the target's borrowed-Token Debug formatting dependency. These are role
comparisons, not equivalent callee implementations or interchangeable relocations.

Replay extracts the actual dynamic function from the linked `.rlib`, rather
than substituting a separate compiler experiment. `linked-dynamic.hex` retains
its complete 330-byte body versus 279 target bytes; its archive/object/body
hashes and all relocations are included. Standard Rust allocation is used only
for authored fixtures; native jemalloc, growth-helper and unwind identity are
not established. No compiler bytes come from the captured ELF.

## Reproduce and controls

From repository root, with pinned rustc, Python, Capstone, pyelftools and GNU ar:

```sh
python3 research/work-items/RE-010-i3917-bridge-rebuild-native-raw-writer/replay.py
```

The no-argument replay verifies its manifest and three exact source/tool inputs,
checks the entire target digest, rebuilds, compares all retained results, and
runs only authored Rust fixtures. Writes go under ignored `work/`. `--record`
is for packet creation only. Builds and mutant checks are sequential (one job).

2,959 fixtures cover fixed/dynamic lengths 0..97 plus boundaries through 1025,
empty input, partial/exact final words, existing output prefixes, full/spare
capacity, each address/integer bit, both integer tags, both dynamic tags,
and all compound tags. All 256 bool-byte values test the observed byte projection;
values beyond 0/1 are synthetic RawToken storage tests, not claims that a valid
native Rust bool or request parser admits them. Python constructs expectations
from the authenticated table using whole-byte-string padding and integer
conversion, independently of the Rust chunk/limb loops.

Six compiled mutants are rejected: shifted address (321 fixtures), reversed
limb order (1,024), bool coercion (254), nonzero padding (408), omitted dynamic
length (880), and compound writes before panic (36). 610 integrity controls
cover every body/table byte and truncation; these establish authentication
sensitivity, not captured runtime behavior. Guard/input preservation and native
layout assertions run for every fixture. Only valid live pointers and slices
are used; huge fabricated lengths, allocation failure and unwind cleanup after
allocator failure are not tested.

`validation.txt` records checks and development failures. Replay is also tested
from a second absolute root containing only this packet, its three pinned input
files and the authenticated target. No historical Git objects are dependencies.
Coordinator owns the full suite and catalogue checks. No progress gates change.

Remaining gaps: 532/580 and 330/279 extent mismatches, allocator and helper
identity, native panic diagnostics/unwinding, production crate integration,
enclosing encoder ABI closure, and full bridge/whole-ELF equivalence. Next bounded
question: recover the original native Token formatting and allocation build
context to compare this complete writer without changing its descriptor ABI.
