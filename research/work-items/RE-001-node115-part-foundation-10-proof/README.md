# RE-001 #3906 | Foundation 10 | Resuming reverse path iteration

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `32d4ba6fa2cf17f1b34236bc2c0768b15e0d7b8d`. MIT. Static offline only.

## Gap and implementation

The dependency-free no_std lib.rs in src/node115-reverse-path-components
always protected a fresh root or initial current directory.
Its standalone src/probe.rs checks fresh std::path iteration only.
Body::new takes the raw suffix after entering Body on both sides.
It keeps the original byte offsets during reverse consumption and trims
leading empty and single-dot segments only in the borrowed remaining view.
For example, the view of `//./.` starts at offset 5 with length zero.
After a reverse drain it starts at offset zero. Two new target_vectors tests
cover these pointers, interior syntax, parents, hidden names and exhaustion.
An initial edit to the fresh API failed make verify because RE-012 pins
the README and lib.rs. Both files were restored. The new src/body.rs
uses the existing Component type and is compiled by path from the integration
test and separately by the verifier against the real rlib. It is not yet
exported from the pinned crate root. Integration requires coordinated review
of those evidence pins.

## Observations and interpretation

offline.log records selected ELF VA disassembly and direct helper calls.
verify.py recomputes .eh_frame ranges, checks whole body digests from
RE-012-reverse-path-components-115, decodes all 513 instructions and checks
every jump lands at an instruction in its FDE. No masks or relocation edits.

* At 0x5c8e8f1 the view reads the copy of +0x38. Equality with 2 enters
  the slash scan at 0x5c8e920. Empty or one-byte dot advances the pointer
  and reduces length by the segment plus the separator if present. The
  loop at 0x5c8e967 ends even on a final dot without a slash. The pointer
  stored at 0x5c8e96b returns through 0x5c8eadd.
* With +0x39 also 2 the branch at 0x5c8e97f selects the zero-floor loop.
  0x5c8ea06 calls 0x5c8e790. Tag 10 causes subtraction and a retry while
  nonempty. The helper's unsigned branch at 0x5c8e798 bypasses both prefix
  tests and clears eax at 0x5c8e7d2.
* In the reverse iterator 0x5cab5ab selects the later front states.
  The two root-bit branches call the same helper at 0x5cab671/6c5 and
  0x5cab7e6/836. Both write length before testing tag 10. On depletion
  0x5cab87b writes back byte 1. We model the resulting exhausted behavior
  with done. Body and the field names are inferred roles.

## Evidence

Change types: non-ui

Test results: Run from the repository root with Linux AMD64, rustc 1.95.0,
Capstone 5.0.7 and the verified local artifact.

```sh
p=research/work-items/RE-001-node115-part-foundation-10-proof
s=src/node115-reverse-path-components
make doctor
make verify
CARGO_TARGET_DIR=$PWD/work/f10-build cargo +1.95.0 test --offline --locked -j2 --manifest-path $s/Cargo.toml
python3 -B "$p/verify.py" > work/f10-replay
cmp "$p/offline.log" work/f10-replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The verifier appends probe.rs to a temporary copy of the
actual Rust library for private length access. It compares every front=back=2
row in the digest-pinned RE-016-path-components-115/cases.tsv static evaluator
output, including both root bits. Using Reverse::new on these body inputs as a control
gave 467 mismatches. Using Body::new gave zero. The 180 helper rows compare
consumption and span, 210 views compare pointer offset and length, and 212
single calls plus 831 drains compare component tags, normal offsets and
lengths, and untrimmed lengths. The checker also rejects an in-memory
change of the front comparison immediate from 2 to 1 independently of SHA.

Runtime logs: offline.log and cargo.log (five tests passed). The trace
comparison reuses recorded static results. No captured code ran. It excludes
helper kind, parent payload, raw state encoding, arbitrary states, forward
transitions, caller reachability and panic paths. No compiler identity or
new registration claimed. Existing catalogue IDs node115-thinlto-5c8e790,
node115-std-5c8e8c0 and node115-std-5cab560 already cover these extents.
