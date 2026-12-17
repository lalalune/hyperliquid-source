# RE-001 #3906 foundation 28 · write count boundaries

Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Tested on a8a597a5cd2e3aaf821bf7a9f781c8ba301a7277. The only Rust unit
is src/node115-file-write-lifecycle/lib.rs. It uses std Unix file and
I/O APIs with no third-party dependencies. The public write_file owns
the file and the private generic write_observed_loop consumes its data.
The earlier [RE-012 packet](../RE-012-file-write-lifecycle-115/) described
an excessive count and a cleanup block. This check connects the two via
the actual exception table and compares the optimized reconstruction.

## Observations

The verifier decodes three signed PC-relative .eh_frame FDEs and checks
their CIE encodings. For the writer it follows the augmentation to
0x3ffee8. Original ELF virtual addresses, no normalization. See
[offline.log](offline.log) for Intel disassembly, slots and Rust relocations.

* After the -1 and zero tests, 0x5ca5305 subtracts RAX from the saved
  remaining count in RCX. JAE accepts equality. Borrow sends execution to
  0x5ca5373 with arguments count, remaining, remaining and a location.
  The call via 0x64df570 reaches 0x16817e0. Its first unsigned comparison
  falls through for start above length, selecting the range-start format
  at 0x447d95 and calling 0x1680e80. The helper names slice_index_fail
  and panic_fmt follow the existing core comparisons in the std-float-link
  and sysroot-call-link packets and fit the operands and format.
* The writer's LSDA covers the call at +0x273 in [+0x263,+0x279).
  Landing offset +0x27d with action zero selects cleanup at 0x5ca538d.
  It saves the exception, calls close with R15D and restores the exception
  argument for _Unwind_Resume through the PLT. This applies if unwinding
  crosses the call. It does not imply that all panic configurations unwind.
* Zero selects the descriptor at 0x64c39a8, length 28, kind byte 23,
  relocated to 0x949bf3. Rust now reports the same WriteZero text.
  The independent optimized object tests remaining below count with JB,
  calls slice_index_fail at +0x1d7 and has its own action-zero cleanup
  at +0x1e3 with close and resume relocations. Its error constructor
  receives 0x17 and 0x1c and references the matching literal.

## Evidence

Change types: non-ui

Test results: Linux AMD64 rustc 1.95.0. Baseline production code with
the new tests gave 5 passes and 2 failures in [baseline.log](baseline.log).
The checkout advanced during work with unchanged crate inputs. The same
tests now pass 7/7 in [tests.log](tests.log). Initial make doctor and
make verify passed on 62fe650d55. Run from repository root with Python 3,
Capstone 5.0.7 and pyelftools 0.32.

Proof of change: The scripted writer consumes two of three bytes before
reporting two against one remaining. The old InvalidData return missed
the bounds panic. Safe slicing now supplies the checked failure. The
existing partial-write case finishes at equality. Mutating JAE to JA
in a private copy of the target body fails the guard after decoding.
No claim that a real kernel produces an overcount.

Runtime logs: Static comparison and offline Rust test logs linked above.
Reproduce the old result by combining the unchanged base implementation
with the current test module, then run the current checks.

```sh
s=src/node115-file-write-lifecycle
p=research/work-items/RE-001-node115-part-foundation-28-proof
mkdir -p work
git show bba22bb63cb4b1e39516eee1911ce640fd55de4a:$s/lib.rs | sed '/^#\[cfg(test)\]/,$d' >work/base28.rs
sed -n '/^#\[cfg(test)\]/,$p' $s/lib.rs >>work/base28.rs
rustc +1.95.0 --edition=2021 --test work/base28.rs -o work/base28
work/base28 --test-threads=1  # expected exit 101
cargo +1.95.0 fmt --manifest-path $s/Cargo.toml -- --check
cargo +1.95.0 test --offline --locked -j2 --manifest-path $s/Cargo.toml --target-dir work/c28 -- --test-threads=1
python3 $p/verify.py >work/replay28.log
diff -u $p/offline.log work/replay28.log
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Limits

Static control-flow and diagnostic comparison only. The test writer
injects an invalid count. No captured execution, ABI or allocation
equivalence, actual close-on-panic observation, syscall trace or durability
claim. The optimized Rust body is 504 bytes versus 657 in #115 and uses
a std Write call. No new byte registration candidate or gate change.
