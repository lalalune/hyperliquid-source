# RE-001 #11363 / #3929: rebuilt exchange spot-charge refusal constant

Component: exchange. Target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
New question: does an actual optimized build of the existing spot-deploy source
retain the exact refusal string extent and a relocation to its start?
This packet does not recover another complete native function or request credit.

## Inputs and scope

`focused-records.json` pins the unchanged MIT source
`src/exchange/src/spot_deploy.rs`, selected target instruction bytes, full target
digest, reference revisions and focused registry search. The module has no
external crate dependencies; rustc's pinned standard library is sufficient.
It is compiled as a real rlib, then used through the new MIT retention wrapper.
An initial direct `--emit=obj` module build emitted only the scaler and no
refusal literal. The retained caller is therefore necessary to instantiate
the charge path from rlib metadata; it is not a duplicate literal definition.
This is an isolated build of the actual module, not the integrated exchange
crate. No existing source, manifest, catalogue or evidence was modified.

The dirty checkout was preserved at `441636338a83f36bd4787dcb3425fce885bc8c2f`.
The saved coordinator snapshot was inspected without fetching. A search there
found prior semantic mapping of this string in the spot-deploy-charge, closure
and mapped-inventory packets, but no #11363 build comparison of this extent.
Previous worker 19 oracle and disableDex comparisons are different constants.
The empty seed catalogue supplies no inferred function boundaries.

## Reproduce

From repository root, offline:

```
python3 research/work-items/RE-001-i11363-w13n19-spot-charge-rodata/replay.py
python3 research/work-items/RE-001-i11363-w13n19-spot-charge-rodata/path-check.py
sha256sum -c research/work-items/RE-001-i11363-w13n19-spot-charge-rodata/MANIFEST.sha256
```

Python requires pyelftools and Capstone. Exact tool versions are recorded in
`measurements.json`. The script uses rustc +1.95.0, edition 2021, opt-level 3,
and remaps only the source root to `/repro`. It builds the unchanged source
rlib, emits the retained caller object, and links with `--emit-relocs`.
Commands are executable in replay.py; transient products go to ignored work/.
Only the new Rust unit-test executable runs; the target and retained main are
never executed. No networking, Cargo registry, or machine-specific Cargo path.
Path-check copies only the packet and required source, with a read-only-use
hardlink to the authenticated target, under two distinct absolute roots. Both
replays require exact equality of all recorded measurements, without masks.

## Observations

The target `.rodata` contains the 35-byte ASCII string
`could not convert perp usdc to spot` at two separate virtual-address extents:
`[0x60e6b2,0x60e6d5)` and `[0x92a2cc,0x92a2ef)`. The selected extent's file
offset is recorded in measurements. Neither extent includes a terminator.
The selected refusal sequence `[0x2c57706,0x2c57723)` writes tag 0xee,
loads the first copy at `0x2c5770b`, stores its pointer, and writes length 35.
Its complete raw bytes and disassembly are retained. This is a bounded
instruction sequence, not a function-boundary assertion.

The emitted object contains one exact 35-byte `.rodata..Lanon.*` section
(flags 2, entry size zero). `.text.retain_charge` references offset zero with
R_X86_64_PC32 at offset 24, symbol value zero, addend -4. The linker retains one
copy at `[0x9a58,0x9a7b)`. Its emitted relocation at 0x138f8 has section-symbol
value 0x9a30 and addend 36: S+A+4 is 0x9a58. Replay also reads the final signed
32-bit displacement and verifies P+4+disp equals that destination.
The final relocation points at the constant start, not a byte-equal suffix or
the other target copy. No byte relocation masks are used.

No `.rela.dyn` relocation has its slot or addend within either target extent.
This says nothing about all static references elsewhere in `.text`.
Both target copies exist physically: global deduplication is disproved for
this literal. One retained build copy does not prove deduplication across the
full exchange crate. Suffix censuses (4, 7, 12 bytes) are raw observations;
no separate consumers have been established, so tail-sharing is unresolved.

## Tests and limitations

Replay verifies a positive exact-byte match and rejects all 35 single-byte
mutations, truncation, extension, left/right selection shifts, three wrong
instruction destinations (including the equal second copy), and four object/
linked destination shifts: 46 negative controls. Two Rust tests exercise
refusal at limit+1 and u64::MAX, acceptance at the limit with zero fee,
refusal preserving the ledger, and ceil division boundaries through u64::MAX.
These are tests of the retained Rust source, not target execution.

The retained wrapper is 177 bytes; it is not the target's full spot-deploy
handler. Caller ABI, full original Rust types, helper behavior, allocations,
error propagation and whole-function equivalence remain unproven. The new
result closes only the constant-and-relocation comparison, with a verified
local exchange refusal use. No shared counters or progress gates change.
Next: establish the second target copy's consumers before attributing a
complete string pool or attempting integrated-layout equivalence.

## Evidence

Raw target bytes, raw relocation fields, object/linked extents, tool versions,
full suffix occurrence lists and negative-control results: measurements.json.
Object disassembly (trailing whitespace removed): object-disassembly.txt. Verification: checks.log.
The original semantic packet is reference context only; its earlier runtime
or coverage claims are not inherited or rerun here.
