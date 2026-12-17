# RE-001 / #11390 / #3929: referenced u128 decimal adapter

Component: foundation / rust-core formatting adapter. Worker 25, node #115 only.
Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Snapshot: `d448906aa8ddf1433cf75a57e8d4757c278f0a54` (coordinator/w11).
New independent MIT Rust: `probe.rs`; offline tests: `tests.rs`.
No shared registry or progress changes; no numerical completion credit requested.

## Question and selection

Recover the complete formatter adapter at ELF VA `[0x5bdb6d0,0x5bdb723)`.
A scan of uncovered FDEs calling the known pad_integral GOT slot selected this
address. The current byte-window registry and every listed shard have no overlap.
Existing residual-twin/direct-call catalogues mention the address but provide no
registered reconstruction of this adapter. This is unrelated to the previous
worker reserve packet. The twin at 0x5be3e60 is not claimed here.

## Observations

`target.asm` retains all instructions. The first argument is dereferenced twice;
two 64-bit loads pass an unsigned 128-bit value in rdi:rsi to 0x167d430. A 39-byte
buffer begins at rsp+1. The returned index selects its decimal suffix and is
subtracted from 39. pad_integral receives the formatter, positive=true, an empty
prefix (pointer 1, length 0), and the suffix pointer and length. Its return is
preserved through the stack/register restore. There are no conditional branches,
other calls, or landing pads in this adapter. `data-xrefs.json` records dynamic
relocations referring to its entry (an empty list means none, not no callers).

The private source name and owning application type remain unknown. `&&u128`
is a layout/behavior reconstruction, not recovery of the original Rust type name.
The exact adapter match supports the standard formatting operation but does not
establish ownership of an enclosing application module.

## Comparison and helper closure

Two identical compiler object builds yield an 83-byte complete source symbol.
Before placement 76 bytes equal; after the two compiler-emitted relocations all
83 equal the target. No opcode, data byte, or instruction is transplanted.
No normalization masks are applied. These are explicit *conditional helper
bindings*, not an assertion that the independent helper has identical machine code:

- source offset 0x25, R_X86_64_PLT32, addend -4: decimal_digits binds to the
  existing core u128 __fmt_inner at 0x167d430;
- source offset 0x47, R_X86_64_GOTPCREL, addend -4: pad_integral binds to GOT
  slot 0x64dfa00. Its R_X86_64_RELATIVE addend independently resolves to 0x167e9d0.

The replay rechecks the full existing compiler-derived bodies for both helpers
against the authenticated target: 1312 and 1265 bytes respectively. See the
specific source evidence paths and hashes in `observations.json`. This reuses
existing evidence; it does not claim new helper recovery or credit. decimal_digits
is an independent division-by-ten semantic substitute, tested against the installed
Rust Display implementation. Its machine code is not the optimized core helper.
A public test entry preserves the helper's general slice ABI and prevents compiler
specialization of the private helper, allowing a direct-call adapter reconstruction.

The existing repository unwind comparator validates the full adapter range, CFA
program, CIE, personality, LSDA and types as equal. A changed CIE initial stack
offset is rejected while executable bytes remain unchanged. Helper-descendant
CFI, callbacks reached by pad_integral, and whole-program helper/data closure are
not newly validated here. The independent helper's own unwind/code identity is
not claimed. No captured code is executed.

## Reproduce and controls

From repository root, with installed rustc 1.95.0, Python 3.12, pyelftools and
GNU binutils 2.42:

```sh
python3 research/work-items/RE-001-i11390-w11n25-u128-decimal-ref/replay.py
```

The same script requires no arguments from its own directory. It creates and
removes temporary compiler objects and an independently built test executable
inside this packet; it refreshes observations and disassemblies. Exact compiler
flags and static comparison commands are in replay.py. It never runs artifacts/.

120 distinct values cover 0, decimal powers through 10^38 and neighbors, u64
carry, and u128::MAX. 2400 helper/format/error checks compare the reconstruction
against installed Rust formatting: signs, zero padding, alignment, Unicode fill,
alternate/precision flags, and failing sinks with partial output. These are
source/sysroot differential tests, not captured-node behavior tests. All 83
single-byte perturbations of the placed body are rejected by exact comparison;
these controls test comparison sensitivity, not semantic fault detection.
The distinct CIE corruption is also rejected. Full raw results are retained.

## Validation and remaining limits

`make doctor verify` passed before work; exact rebuild readiness remains false,
and Ghidra is absent. `make reproduce` passed (reproduce.log). Root and packet
replays, manifest validation, and git diff --check are recorded in checks.log.
The subsequent make verify passed. The broad make test run was interrupted
after starting its 3200-module suite; it is NOT a pass. Its partial output is
in repository-partial.log (trailing whitespace stripped for git diff checks). make catalogue-check failed on the existing byte
evidence digest for RE-007-i3916-risk-tier-by-leverage/records.json. That file
is byte-identical to HEAD (catalogue-baseline.json), and this packet changes no
registry files. The failure was left intact under the packet-only scope.

Initial experiments are retained as observations: directly delegating Display
produced a 9-byte tail adapter; an exported independent helper produced an 84-byte
GOT-call adapter. Neither was counted as a match. The final private helper plus
general public test entry produced the exact 83-byte adapter shape. During replay
development, an unnamed section relocation required resolving its section name;
the CIE negative control correctly returned exit 1 and is now handled explicitly.

The complete adapter body and CFI are recovered subject to the two named helper
bindings. This is not a complete new byte-identical helper implementation, a node
build, or end-to-end behavior/equivalence claim. Next: validate the optimized u128
helper's descendant references and CFI from its published compiler object, then
link that licensed implementation into an independently built integration harness.
