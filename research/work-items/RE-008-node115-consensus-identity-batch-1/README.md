# RE-008 · #3926 · Matching the four #115 consensus B-tree encoders

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `685618a3599e6bc5697075423c606d9a3f9e34d3`. Scope is the two ordered
status collections and both output sinks. All ranges are ELF virtual addresses.
The [original signing packet](../RE-008-node115-consensus-signing/README.md)
and [writer bindings](../RE-008-node115-consensus-signing-bindings/README.md)
retain their negative results. No component gate changes.

## Reproduce

From repository root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
(59807616e, LLVM 22.1.2) with the bundled Linux shared LLVM library.

```bash
A=research/work-items/RE-008-node115-consensus-identity-batch-1
B=research/work-items/RE-008-node115-consensus-signing-bindings
mkdir -p work
(cd "$A" && sha256sum -c MANIFEST.sha256)
python3 -B "$B/verify.py"
python3 -B "$A/verify.py"
rustc +1.95.0 --test --edition 2021 -Copt-level=3 -Coverflow-checks=yes "$B/cases.rs" -o work/cases
work/cases
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make index fde-index
make catalogue && make verify test catalogue-check
```

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) covers the original comparisons,
two fresh builds, corruption checks, writer fixtures and locked crate tests.
The capture precedes completion of the full repository suite.

Proof of change: [Records](records.json) retain the original body hashes,
the exact rustc command, both object hashes, ordered object references and
all raw difference offsets. [Rebuilt sections](rebuilt.hex) are contiguous
whole functions in record order. The binding verifier rechecks the signature
and deque sites at `0x59681d0` and `0x5827e70` independently.

Runtime logs: [Static comparison and Rust tests](validation.txt).
Only independently built code was run. No node execution or signing.

| Role | FDE | Before | Now | Raw equal | Equal outside RELA |
|---|---|---:|---:|---:|---:|
| Map write | 0x51ff790..0x51ffa9d | 763 | 781 | 756 | 753/753 |
| Set write | 0x542d2c0..0x542d591 | 703 | 721 | 699 | 697/697 |
| Map count | 0x5200190..0x5200489 | 743 | 761 | 736 | 733/733 |
| Set count | 0x542d860..0x542db04 | 658 | 676 | 649 | 648/648 |

## Implementation and comparison

The existing independent [Rust comparison unit](../RE-008-node115-consensus-signing-bindings/write.rs)
uses ordinary BTreeMap and BTreeSet iteration. The blocking discrepancy was
in LLVM layout. The direct rustc object shares the two clears and the
leaf-length comparison across paths. The node repeats the comparison
after traversal and for an initial leaf. The length loads are at node
offsets 0x13e for maps and 0xe6 for sets. The change in branch placement
and alignment yields the same 18-byte difference in all four cases.

The packet-local [compiler step](compile.py) uses the pinned compiler's
LLVM C API on unmodified rustc bitcode. It sets function and constant
sections, uses PIC and aggressive code generation, and enables unreachable
traps except after noreturn calls. The control builds without scheduling
and reproduces all four prior body hashes. The scheduled build stably
orders simultaneous PHIs in every block of every defined function,
putting those used locally first. It changes no incoming values, opcodes,
successors or call targets. LLVM verifies the module before object emission.
No target binary or comparison records are inputs to this build step.

[Verification](verify.py) decodes FDEs and checks the same ordered helper,
Location and GOT bindings as the prior packet. Only the 27 actual four-byte
PC32, PLT32 and GOTPCRELX displacements are masked. GOTPCRELX calls remain
indirect. Applying S + A - P at the recorded placements reproduces all
2,939 bytes. Changing any one addend or destination fails this check.
Changing the entry opcode fails even with masks. The two fresh directories
must agree on bitcode and both complete objects.

## Results and limitations

Four relocation-qualified windows, zero raw-equal windows, 2,840 raw-equal
positions and 2,831/2,831 unmasked bytes. This is a reproducible scheduling
choice. The original build settings, linked helper closure, full data and
whole ELF identity remain open. The next uncovered FDE in the closure
packet by size is the TC producer dispatch at 0x564b510.

## Replaying the original helper intersection

After the four registrations, the original signing-bindings replay stopped
at `ValueError: helpers.tsv`. Its live lookup also found 49 linked dependencies
whose original unlinked hashes differed. The archived table, the 258 windows
and the 2,467 operand observations are unchanged. Replacing the expected
table would have lost the historical comparison.

After the upstream reconciliation in `7c0bd96b4`, the shared
[replay](../RE-008-node115-consensus-signing-bindings/references.py)
checks the live matches and replays the original sections using
[the original helper sources](../RE-008-node115-consensus-signing-bindings/helper-sources.json).
Its [output](references.txt) agrees byte for byte with the independent
replay, including the original four failed extents.

```bash
python3 -B research/work-items/RE-008-node115-consensus-signing-bindings/references.py
```

PR #11149 at `aa3f809232a9bc21b84802f8733004e7b913e34c` supplied an
independent cross-check. Its tree-writers associated.bin slices indexed
by associated.json have identical object-body hashes at all four entries.
That build uses two ThinLTO units and records GOTPCREL for the indirect
calls where this packet records GOTPCRELX. Both preserve the indirect
opcodes. No source or object from that PR enters this build.

## Upstream comparison after rebase

Main adopted the four ThinLTO comparisons from #11149 in `536c26091`
during the independent rebuild. Each of the four unlinked object bodies
has the same digest as the corresponding scheduled build here. Keep the
upstream `node115-fp-re008-tree-writers-*` IDs and count each interval
once. The batch verifier independently compares the four full
sections with the associated ThinLTO object, including every relocation
offset and addend. Only the GOTPCRELX to GOTPCREL distinction is allowed.
