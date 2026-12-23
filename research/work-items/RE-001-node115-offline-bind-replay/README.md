# RE-001 · #3929 · Replay of node #115 static evidence and Rust comparisons

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `ca7a36d91a753209e67dd48b682f05dfa6dbcff2`. All ELF reads are
static. Only the independently built Rust controls and verification tools
ran. No identity or release gate changed.

## Blockers and corrections

The catalogue check stopped at the numeric selector test digest. A later
`make verify` failed at the LU HPA leaf control. Several tests could no
longer import a binder or reach their native operand checks. Of 87 selected
suites at ec4ab938f8, 22 failed. The original failure list and the new
Linux results are in offline.log.

* The ABCI observers and timer, bucket guards, tag counter and timing
  binders emit binary64 fields, including the 2^64 saturation threshold.
  Rendering rejected those bind results. Permit the measured constants
  only under their float-bearing fields and preserve the nested type and
  cycle checks. Remove the second conflicting step-name renderer.
* Snapshot mapped images and mutable counterexamples before the exact
  bytes API. Resolve the hardfork hash operand at 0x5a6ce51 in the ELF
  to 0x93afe8. The CLI fixture places a little-endian 0x10 at 0x1002.
  The arena replay now consults the same native-width descriptor offsets
  for live slots as for installation. Restore missing test imports and
  the cycle diagnostic required by the rejection control.
* Rebuild and replay seven retained Rust reports. Compare their complete
  records to the previous ones. The log lists every changed field. Code
  bodies, operands, case counts, and mismatch counts agree. The write
  progress report now records Linux Rust 1.94.1 in place of the Windows
  compiler, with six compiled and four native counterexamples rejected.
  The other reports retain the same compiler. Manifest pins follow the
  reviewed tool, test and report changes.

## Reproduction

From the repository root with Capstone 5.0.6 and Linux rustc 1.94.1
installed, run the following in Bash.

```bash
compiler=$(rustup which --toolchain 1.94.1 rustc)
for item in NODE115_DAYCOUNT PACKED_WORD NEWLINE_REQUESTS NUMERIC_SELECTOR CHECKSUM PRIORITY_THREE WRITE_PROGRESS
do
  export "HYPERLIQUID_${item}_RUSTC=$compiler"
done
p=research/work-items/RE-001-node115-offline-bind-replay
python3 tools/run_tests.py --only $(cat "$p/cases.txt")
make verify
```

The Linux run partitioned cases.txt across eleven isolated invocations.
All 169 files passed with 2,057 unittest cases and 66 pytest cases.
The compiler-dependent checks ran with no skips. The date replay covers
342,074 cases, the packed-word replay covers 1,047 initializations and
10,470 steps, and the newline, numeric, checksum, priority and write
comparisons cover 27,944, 266,848, 2,684, 85,203 and 3,136 evaluations
respectively. All seven record zero mismatches. Their original behavioral
limits still apply. This selection does not establish a full-suite pass.
