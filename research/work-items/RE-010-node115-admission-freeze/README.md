# RE-010 · First shared admission check at 0x2c202b0

Issue #3924, action-dispatch. Linux x86-64 node #115 only.
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1c43f3830da364420805af6c4ccc06b2e3f48663. All addresses are
linked virtual addresses unless given as offsets. Static analysis only.

## Question and results

Can the production [freeze loop](../../../src/action-dispatch/src/checks/freeze.rs)
reproduce the complete 1,019-byte FDE at 0x2c202b0..0x2c206ab?
The [initial attempt](../RE-010-node115-dispatch-admission/README.md)
had 953 bytes and the [two-switch build](../RE-010-node115-dispatch-admission/freeze-switch/README.md)
had 1,017. Neither is counted here. The new [Rust projection](main.rs)
uses the production loop and key declarations with the lookup trait on
the spot subobject at +0x90. It gives the same 1,017-byte length with
default PHI folding. Setting the LLVM PHI folding threshold to zero
moves the first descent's multiple-of-eight path to +0x3ab and recovers
the two separate height resets at +0x11e and +0x123. This setting is
a way to reproduce the layout. The original build flags are unknown.

The new ELF FUNC spans 1,019 bytes. Raw equality is 987/1,019.
All 987 bytes outside eight four-byte RELA fields agree. Every field
has addend −4. Replacing the unlinked operands using the following
bindings reproduces the complete target text.

| Operand offset | Type | Destination |
| --- | --- | --- |
| +0x211, +0x255 | PC32 | 0x60a730, both B-tree iterator exits |
| +0x292 | GOTPCREL | 0x64e7a88 to pair lookup 0x3c48920 |
| +0x355 | GOTPCREL | 0x64dfb50, dynamic memcmp |
| +0x3e0, +0x3ed | PC32 | panic locations 0x64768d8, 0x642fbc0 |
| +0x3e6, +0x3f3 | GOTPCREL | 0x64df830 to unwrap failure 0x1680c10 |

All five table relocations reproduce the observed offsets +0x70,
+0x268, +0x2c2, +0x70, +0x70. The market arm tests for spot and copies
the 20-byte address. Token lookup uses stride 0x158 and checks mode
one before set membership. The result tags are 0x16e and 0x1a2.
All 92 distinct call sites are checked against the prior handler census.

The ABI projection assumes valid key and vector representations. The
Cell prefix models aliasing and the error union models layout only.
The pair implementation and other callees are unmeasured here.
The navigation panic location agrees. The token source location
differs between main.rs and spot_meta.rs. The 16-byte LSDA at
0x26d888 agrees. The Rust FDE has four extra trailing zeros relative
to the 84-byte record at 0x118afd0. These data and metadata are outside
the text count. No identity gate changes. The two outstanding handler
entries and three central callers still need independent comparisons.

## Evidence

Change types: non-ui

Test results: Two fresh object builds agree. Fifteen offline Python
tests passed including mutations of both switches, each field and
binding, table destinations, control flow and truncation. All 272
action-dispatch Rust tests passed.

Proof of change: [Raw comparison, placements and callers](records.json)
and [unlinked Rust bytes](rebuilt.hex). The prior negative comparison
is retained in the registry.

Runtime logs: [Compiler, default control, targeted tests and Cargo
summaries](offline.log). Only rebuilt code was run. Use Python 3.12,
Capstone 5.0.7 and rustc 1.95.0 with LLVM 22.1.2 from the repository root.

~~~sh
p=research/work-items/RE-010-node115-admission-freeze
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest -v tests.test_action_dispatch_freeze_115 tests.test_action_dispatch_closure_115 tests.test_action_dispatch_shared_admission_115
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
