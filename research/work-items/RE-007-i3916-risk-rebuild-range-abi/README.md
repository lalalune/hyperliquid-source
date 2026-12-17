# RE-007 / #3916: range-wrapper ABI and bound-CFG recovery

Component: risk. Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `3d3ed2b2091bca8339384ddaf843255138fbf922`; fetched main:
`c431aa8c42281e456f636142f9470b91c790675e`. No changes to the owned
clearinghouse files were present in that main comparison. New MIT Rust and
checks are confined to this packet; existing modules are reused under their
repository license.

## Result and scope

The previously unmatched range wrapper at **0x3cd80d0..0x3cd8292**
now has a complete, independently compiled candidate with a checked
explanation of its instruction differences. **It remains an extent mismatch:
437 source bytes versus 450 target bytes.** This is a static CFG/ABI result,
not a raw identity result, new coverage denominator, or acceptance gate.

The prior operand packet left this wrapper opaque. Earlier range packets
established logical flat/tree behavior; the catalogue already includes the
three alloc helper bodies. This packet adds the wrapper's complete bound
decision partition, compiler-to-target call bindings, output-store analysis,
and all-bound-kind tests. Existing helper coverage is not counted again.

The safe Rust candidate borrows the bound keys via `RangeBounds`, rejects
reversed finite intervals and equal excluded endpoints, and explicitly
returns the empty variant if the flat partition indices are reversed.
It preserves references to the stored rows. It imports only the existing
`src/clearinghouse/src/margin_tiers.rs`; it does not read inferred source.

## Observations and proof boundaries

All coordinates are original ELF virtual addresses; the replay derives file
offsets from ELF sections and checks actual source and target FDE extents.
Both maintenance (call 0x38b54dd) and backstop (call 0x38b532d) reach this
wrapper. Their complete caller FDEs are decoded to verify instruction boundaries.

| Region | Source offsets | Target offsets | Result |
| --- | --- | --- | --- |
| ABI setup | 0..35 | 0..35 | 35 identical bytes |
| Bound guards | 35..87 | 35..100 | Complete static predicate partition agrees |
| Search/output/panic tail | 87..437 | 100..450 | 304/350 raw-equal; 300/322 equal outside relocations |

The tail's 22 non-relocation differences belong to one 23-byte block:
source 378..401 / target 391..414. Both contain exactly the same five
`mov` stores: tag 1 at output +0 and four iterator pointers at +8, +16,
+24, +32. The target writes the tag first; the source writes it last.
The checker verifies their decoded operands and that no other instruction
occurs in the block. These disjoint stores commute under the valid,
exclusively borrowed output assumption. They remain differences in the raw
comparison; they are **not masked**.

The guard certificate is static abstract interpretation of decoded CFG edges,
over lower tag × upper tag × unsigned key ordering: 3 × 3 × 3 = 27 states.
It proves 22 accepted and five rejected states for both preludes, visits every
guard instruction, verifies finite bounds before key reads, and checks that
accepted/rejected states partition the entire domain. It does not execute
captured instructions, concrete native pointers, or the captured program.
Valid tags are Included=0, Excluded=1, Unbounded=2. The ordering abstraction
covers all u64 values; the Rust matrix separately exercises zero and u64::MAX.

Seven four-byte compiler RELA fields remain visible in the wrapper:
five PLT32 calls, one PC32 Location, one GOTPCREL panic call, each addend -4.
Their source symbols, original target operands and raw comparison offsets are
in `comparison.json`. The five call sites bind to:

- 0x35c14a0..0x35c1a35: B-tree boundary search, 1,429 bytes; 1,357/1,357
  non-relocation bytes equal. Its 18 internal relocations remain unresolved.
- 0x4550ee0..0x4550fc4: count keys <= bound, 228/228 raw-equal, called twice.
- 0x45510d0..0x45511b2: count keys < bound, 226/226 raw-equal, called twice.

The wrapper's Location at 0x6484f70 resolves through an ELF RELATIVE relocation
to the pinned Rust source path `library/core/src/slice/index.rs`, 1020:51.
Its length/line/column agree with the compiler-generated 24-byte Location.
The panic GOT slot 0x64df570 resolves to FDE 0x16817e0..0x16818a8.
This identifies the boundary-error call, without claiming its body is rebuilt.

## Build and controls

Linux x86-64; rustc 1.95.0, commit
`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2.
The verifier records the exact compiler and Capstone versions, input hashes,
symbol lengths, FDEs, all source relocation records and original guard bytes.
It compiles sequentially twice and requires identical extracted functions.

Flags: edition 2021, opt-level=3, overflow-checks=on, codegen-units=16,
`llvm-args=-simplifycfg-sink-common=false`, emit=obj. Disabling common-code
sinking exposes the target's separate variant stores. This is a reconstruction
setting, **not proven original build provenance**. The candidate's prelude and
flat-store order still differ. No assembly or target bytes are inserted into
the compiler output. `source.hex` is the complete compiler-produced wrapper.

Sixteen negative controls reject strict/inclusive branch mutations, shifted
CFG boundaries, changed opcodes/output stores, omitted relocation masking,
truncation, helper opcode corruption and an exchanged flat-helper binding.
The positive region checker runs before the same checker receives mutations.

Seven Rust tests pass: three new range tests plus four imported layout tests.
The new matrix checks forward/reverse enumeration for 1,350 combinations of
bounds and empty, flat, wrapped, leaf-tree and internal-tree storage; other
tests check invalid-bound tags and borrowed row identity. They execute only
the reconstruction. These tests supplement static evidence, not target
differential execution.

## Replay

From the assigned checkout, with the offline pinned toolchain:

```sh
P=research/work-items/RE-007-i3916-risk-rebuild-range-abi
python3 "$P/verify.py"
rustc +1.95.0 --edition=2021 --test -C opt-level=3 -C overflow-checks=on \
  "$P/probe.rs" -o work/worker24-range-tests
work/worker24-range-tests
python3 research/work-items/RE-007-i3916-risk-rebuild-margin-operands/verify.py
make doctor verify > work/worker24-followup-doctor-verify.log 2>&1
make reproduce > work/worker24-followup-reproduce.log 2>&1
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

See `validation.txt` for actual results. Full suite/catalogue integration is
coordinator-owned. No network action except the authorized main fetch occurred.

## Remaining gaps

No complete function here becomes raw-equal. The static argument assumes valid
Rust enum values, valid sorted containers and exclusively borrowed output.
Malformed native memory, allocation/ownership recovery and concurrency are
outside it. The tree helper's internal jump-table/panic/data relocations,
panic body, exact original linking, exception metadata and whole-component
identity remain open. The earlier three quantity Location placements also
remain inferred; this packet does not change that result. Next recover the
tree helper's actual jump-table/data relocation bindings and close the
slice-index panic body, then recover original wrapper code generation.
