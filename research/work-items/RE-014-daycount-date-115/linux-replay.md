# RE-014 raw-day constructor replay on Linux

Issue #3906, Foundation. The native constructor spans ELF virtual addresses
`0x1628f50..0x16290ca` (378 bytes, 92 instructions). The input is Linux
x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Blocker and repair

At `0a87616d12a444c4f91ad94bc8494ddeb446e37d` the static binder raised
`IndentationError` at line 28 during import. The constructor comparison,
including both authenticated calendar tables, could no longer start.
Restore the calendar arithmetic to its original block and the ELF analyzer
to module scope. Preserve the month-length check added by #8079. That check
validates inputs to the host calendar helper. The native entry takes a raw i32 day.

A separate provenance check already failed at
`90c753312bc03b9c2cc6c35598a0ba597332a463`. The shared own-code evaluator
had changed since the original comparison. This replay uses the current
evaluator and retained driver, and leaves their source intact.

## Reproduction

On Linux x86-64 with Python 3.14.8, Capstone 5.0.7 and rustc 1.94.1
(e408947bf, LLVM 21.1.8), run from the repository root with a fresh output directory.

```sh
python3 -m py_compile tools/daycount115_static.py
python3 -m pytest -q tests/test_daycount115_static.py
python3 -u tools/daycount115_rust.py \
  --rustc "$(rustup which --toolchain 1.94.1 rustc)" \
  --out-dir work/issue-3906/daycount-replay-final
```

[Progress output](linux-comparison.log) and the [Linux result](rust-validation.json)
record 342,074 cases with zero differences, including two full 400-year periods.
All three independent Rust source mutations and all four native operand/table
controls changed the predicted result. The exact counterexamples, unchanged
unwind records, native data bindings and compilation flags appear in the JSON.
Only independent Rust objects entered the evaluator. The captured ELF was read as data.

The [original Windows-host result](rust-validation.6cd872670.json) is preserved
byte for byte from `6cd87267003818d72623c14c1c39de54c377ada8`.
The two records differ only in the binder and evaluator source hashes, compiler
host and executable hash, and elapsed time. Both builds produced the same Linux
object and 381-byte function. The original own-code disassembly also reproduces
byte for byte. The scope remains the scalar contract. The native function's
typed callers, panic policy and code identity remain unresolved.
