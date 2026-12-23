# RE-008 #3926 — Can the membership fraction be tested by division?

Consensus, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 2b2bf49057a4cd5a8d75c76f6ce626e04cb0a768. Static observation
and offline differential tests on independent Rust. No captured execution.

## Replay from repository root

Use Python 3.12.3, pyelftools 0.33, GNU readelf 2.42 and rustc 1.95.0.

```sh
d=research/work-items/RE-008-node115-stake-count-gate
bash "$d/member-map-iterator-2387b20/run.sh"
bash "$d/member-linked-threshold/run.sh"
cargo test --offline --locked --manifest-path src/node115-stake-count-gate/Cargo.toml
```

Two identical probe objects precede the linked comparisons. result.log
retains input hashes, both code images, relocation masks, destinations,
fixture hash and both Rust sweeps. Cargo ran eight tests successfully.
Work files under work/member_joint are regenerated.

## Linked evidence

The first object-only comparison had equal pool data. Here we follow
the linked predicate in the joint iterator build. See ../native/2738a80.objdump
for ELF VAs and result.log for the full FDE comparison (487/511 raw,
487/487 outside six four-byte relocations). At 0x2738b04 R13 loads
0x64dfb50, followed by EDX=20 and CALL R13 at 0x2738ba3. The rebuilt
slot 0x502c8 has the same GLOB_DAT memcmp@GLIBC_2.2.5 import. The
separate target JUMP_SLOT is irrelevant to this instruction.

MOVQ at 0x2738c12 consumes eight bytes at 0x451210. MOVAPD at
0x2738c1e consumes sixteen at 0x450170. All 24 match the local linked
operands. Each single-byte low-bit mutation fails equality. PUNPCKLDQ
interleaves each u64's low and high words with exponent words for
2^52 and 2^84. SUBPD removes the biases and ADDSD combines the lanes.
compare.py replays those operations twice from the target operands,
then MULSD and ordered SETA under default binary64 rounding.

## Counterexample and limits

For 15 matches among 22, the nearest binary64 ratio times 22 rounds
one representable value below 15. The strict product test passes.
Dividing first rejects it. The next higher fraction fails both.
Of 6,240 positive threshold cases (all 1 <= matches <= size <= 64,
nearest ratio and both neighbors), 186 discriminate against division.
The standalone predicate and public evaluate both agree with all 6,240
in debug and optimized runs, including an absent last-byte neighbor,
a duplicate projection and a passing first stake gate. Nine synthetic
conversion boundaries include u64::MAX without allocating huge trees.

This supplements 0x2738a80..0x2738c7f only. No extra registration,
full gate, dynamic libc identity, nondefault rounding, unwind or
whole-ELF claim. Next compare the second key collector's linked
sort dispatch before the predicate at 0x28aa2b1.
