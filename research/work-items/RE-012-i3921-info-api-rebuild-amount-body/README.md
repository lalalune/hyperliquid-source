# RE-012 #3921: complete amount formatter compiler comparison

Component: info-api account response encoding. Target: Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `28db14324bba70fec04fd2692ad2adbec7958044`. New MIT Rust and analysis.

## Result

This supplies a fresh, complete Rust compiler candidate for the unresolved
amount formatter **0x44a61d0..0x44a6312**, including its allocation-failure and
unwind cleanup code. Both bodies are **322 bytes**. After placing exactly eight
compiler relocations, **204/322 bytes agree; 118 differ**. The candidate is
**unmatched**. No normalization, padding, byte transplantation, new coverage,
registry update or gate claim is made.

Earlier packets established decimal behavior and the abstract account
serializer's call bindings, but did not supply this complete function's
compiler comparison. This packet does not repeat their behavior as a new
finding. Its new result is the complete measured candidate, the surviving
control-flow mismatch and its explicit call/data dependencies. The user's
previous typed-summary increment is deliberately not recreated.

## Static observations and ownership

Coordinates are original ELF VAs; replay maps PT_LOAD file offsets. `target.json`
contains precise FDE/CIE bytes and body hashes for the formatter and three
ownership witnesses, plus the exact empty seed record. It does not pin a
changing catalogue or an entire implementation crate. Replay independently
checks PC-relative FDE starts, lengths and CIE references, completely decodes
the four ranges and rejects branches into instruction interiors.

MarginSummary at 0x2f13cb0 calls 0x2ebfd30, which tail-jumps to 0x2edf980.
That writer's indirect call uses slot 0x64e5bd8, whose RELATIVE addend is
0x44a61d0. This supports use by info-api; the helper is also shared elsewhere.
This is a bounded ownership witness, not a census of incoming references.

`observations.txt` preserves the complete small target routine and six
relevant dynamic relocation records. `compiler-disassembly.txt` is the
unlinked compiler body, and `comparison.json` records all original compiler
symbol names, offsets, relocation kinds/addends and target bindings.
The ordered external references agree in role: binary64 Display,
precision-10 template, format_inner, malloc, sized deallocation,
allocation error, cleanup deallocation, and Unwind_Resume. Only declared
PC32/GOTPCREL/PLT32 fields are linked. The template's eight bytes are compared
directly with compiler data. The target loop's first empty-string branch is
long at +0x45; the candidate uses a short branch and different loop/block
layout. Equal extents do not make those instructions interchangeable.

The exact focused helper catalogue records are retained in
`helper-records.json`; their target bodies are rehashed. Four records carry
prior equal source hashes; format_inner at 0x141e3a0 remains unequal. Those
prior comparisons are context, not newly reproduced helper builds or credit.
The source names assigned to target slots are supported interpretations of
the compiler call roles and prior records, not recovered private symbols.

## Replay

From repository root, with the target and repository vendored dependencies:

```sh
python3 research/work-items/RE-012-i3921-info-api-rebuild-amount-body/replay.py
```

No arguments, networking, historical Git objects or captured execution are
needed. Only newly compiled Rust test programs run. Outputs go to ignored
`work/amount-body-115/`. Requires Python 3, Capstone, pyelftools, GNU native
build tools, Cargo and rustc 1.95.0. The packet-local Cargo manifest uses only
existing vendored dependencies and its lockfile. Builds are offline/locked,
opt-level 3, overflow checks on, ThinLTO, 16 CGUs, save-temps and at most two
jobs. The only allocator is public tikv-jemallocator 0.6.0 with the repository's
vendored jemalloc-sys. `inputs.json` pins focused dependency entry/build files;
it does not claim a complete vendored C-source authenticity audit.

Replays in two independently copied absolute repository paths use only this
packet, the six directories listed in `dependency-roots.json`, and a copy of
the authenticated target. They require no prior evidence packets, shared
registries, tools directory or external Cargo registry sources.

## Controls and limits

The reconstructed function passes **4,250** independent Decimal-oracle cases:
rounding boundaries and adjacent binary64 values, signed zeros, subnormals,
maximum finite values, both infinities, both signs of every one-hot NaN
payload, and deterministic broad bit patterns. A separate plain-rustc build
also passes all cases. Three separately compiled source corruptions produce
**170** mismatches for precision 9, **1,048** for retained negative zero and
**3,920** for removing the final-zero guard. Fourteen target conditional/jump
edges redirected into instruction interiors are rejected with the body-hash
guard bypassed. Whole-body identity controls are explicitly **zero**, because
the positive identity comparison fails.

These are static comparisons and execution of reconstructed code, not target
execution or emulation. No allocation-failure injection, target decimal-helper
execution, whole decimal conversion closure, allocator equivalence, LSDA/CFA
program equivalence or whole-ELF identity is claimed. All 118 unequal bytes
remain recorded; there is no narrow-check substitute for full identity.
The next question is which established source/build choice accounts for the
trimming-loop CFG difference, followed by the unequal format_inner helper.
Full-suite/catalogue checks and integration remain coordinator-owned.
