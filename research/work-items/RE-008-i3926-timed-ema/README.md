# RE-008 #3926 · Timed latency update, 0x5a72580

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `6f45bd37d9`. Addresses are ELF virtual addresses. Ownership is the
[consensus inventory's provisional assignment](../RE-008-node115-consensus-binary-inventory/inventory.tsv).
The callers are the tree and ring paths of [round latency retain](../RE-011-i3917-round-latency-retain/README.md).
The update is written in terms of the [foundation tracker](../../../src/node115-base/src/guards/ema.rs).
Names, original crate boundaries and the constructor remain inferred.

## Result

Can Rust reproduce the entire sample update, including the fallback on calendar
overflow and the selection of the exponential weight? The previous
[foundation](../RE-001-node115-foundation-ema/README.md) and retain probes
gave 799 bytes. This [observer](cons/src/ema.rs) and
[accumulator](base/src/ema_tracker.rs) give **846 bytes**, the complete
`0x5a72580..0x5a728ce` FDE. The [unplaced object](bodies.bin) matches at 789
positions, including all 782 outside 16 four-byte compiler relocations.
All 57 differences are inside those fields. The unplaced comparison remains
under `prior_candidate`, including its relocation pointer and unwind evidence.

The registered source now uses the [separate placement replay](../RE-008-i3926-ema-observe/).
The two builds agree on all 846 unplaced bytes, 16 field shapes and the
unwind record. Applying the second replay’s symbol addresses to this
build’s offsets and addends reproduces all 846 target bytes. The addresses
use target-specific evidence, including a constant pool proximity rule.
This does not establish independent linking or change the identity gate.

The CIE and all 64 bytes of the CFA program agree. Neither side has an
exception table. The [records](records.json) retain the object symbols,
field kinds, addends, data content, unwind and helper offsets. [The log](offline.log)
shows the six GOT slots, ten PC32 references and corruption controls.
Only the first 846 bytes are registered. The other 1,321 bytes are three
already known Chrono helpers from this build.

## Why this form

* The time must be later than the supplied cutoff and later than the reference
  plus 30 seconds. [Sample + TimeDelta](base/src/lib.rs) saturates at the maximum
  calendar value. The external operation keeps three references to fields
  of that value. The direct unwrap in the old probe uses immediate values.
* The last accepted time at +40 rejects an older stamp. An equal stamp
  can still advance the inner clock at +24. The seconds helper takes the
  two stamps by value and computes both integer parts before conversion.
* The validity test uses eager boolean `&`. Both comparisons are free of
  side effects. With short-circuit `&&` the same harness gives 791 bytes.
  The accepted form prepares the quotient classification before calling
  exp. Negative nonzero and nonfinite quotients retain the previous weight.
  Finite positive quotients can give exponential underflow instead.
* The accumulator bounds the factor before updating the inner time, scales
  both sums, uses fused multiply-add for the numerator, then adds elapsed
  weight to the denominator. The outer time is written last.

## Operand checks

The verifier decodes each linked displacement using its compiler addend.
It checks all three pointers into the same 12-byte calendar maximum, both
uses of 1.0, the nanosecond divisor, infinity, the sign mask, assertion text
and the nested source location. The location is `base/src/ema_tracker.rs`,
line 41 column 13, reconstructed with that path and position in mind.
Source coordinates are target-informed.

The three called Chrono functions match outside their own relocation fields
in the same build. The exp slot names the dynamic import. The other slots
resolve to the [FMA dispatcher](../RE-002-node115-libm-fma-dispatch/README.md)
and the core panic routine. These checks use the target to validate
destinations. They do not derive a link layout, reproduce system libm,
settle the callers' full bodies or establish consensus identity.
No acceptance gate is changed.

## Reproduction

From the repository root on Linux x86-64 with Rust 1.95.0 and Python 3.12,
use the verified capture as read-only data. No node or release probe runs.
The five [Rust tests](tests/gates.rs) run on synthetic times and sums.
Their [output](typed.log) starts at the test runner.

```sh
set -eu
mkdir -p work
p=research/work-items/RE-008-i3926-timed-ema
export CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$PWD/work/timed-ema-tests"
sha256sum -c "$p/MANIFEST.sha256"
python3 -B "$p/verify.py" --rebuild --controls > "$PWD/work/timed-ema.log"
diff -u "$p/offline.log" "$PWD/work/timed-ema.log"
cargo +1.95.0 test --locked --offline --manifest-path "$p/Cargo.toml" --test gates
python3 -B tests/test_timed_ema_115.py
```

[verify.py](verify.py) alone replays the stored compiler output. A rebuild
stages the same three vendored dependencies under the temporary workspace.
Keeping path dependencies outside it made the compiler symbol hashes depend
on the checkout location even though the code was identical. Two different
checkout roots now reproduce the complete byte stream, records and log.
Temporary build directories remain under `work/`. The release profile uses
ThinLTO, 16 codegen units, overflow checks and LLVM import limit 100.
The build extracts the saved objects before any target comparison.

With `--rebuild --controls`, changing the strict reference deadline to
allow equality preserves the length but changes fixed bytes at offsets
249, 288, 298 and 307. The typed cutoff test also fails on that edit.
The replay controls change opcodes, truncate a helper, alter every addend
and field, corrupt each data reference, swap a math binding and change
every CFA byte individually.

The existing EMA lookup registry test compared a slash-delimited registry
key to the native spelling of a Windows path. That blocked the combined
lookup and update replay on Windows. Formatting the expected relative
path with `as_posix()` retains exact equality, including every directory
and the filename. The stored path and all byte comparisons are unchanged.
