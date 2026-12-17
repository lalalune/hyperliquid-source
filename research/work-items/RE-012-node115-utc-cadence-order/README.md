# RE-012 | In what order does the UTC gate read its inputs?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `transport`, task RE-012, issue #3906. This continues the
[earlier gate packet](../RE-012-node115-utc-cadence/README.md), which recovered
the arithmetic of `0x154ce40` but left its body at 353 of 416 bytes.

The gate is now complete: **416/416 raw-equal bytes**. Before linking, 392
bytes already agree. The other 24 belong to six operands, all predicted from
data outside the gate.

## Observations

- `0x154ce5f..0x154ce72` read the date, seconds and fraction of the current
  sample, then the interval. The previous time follows at `0x154ce76`.
- `0x154ce7a` spills the previous date before the conversion call at
  `0x154ce88`. The receiver of the sum is therefore copied before its argument
  is evaluated.
- The three comparisons load the sum through a pointer and the current sample
  from a register or spill slot. The sum is the left operand.
- The out-of-line deadline at `0x1570f30` (286 bytes) has the same arithmetic.

## Inferences

[`Sample`](../../../src/node115-base/src/time.rs) is an ordered newtype over the
Chrono value, with `Add<f64>` as its saturating sum.
[`Cadence::tick`](../../../src/net-utils/src/ip_semaphore.rs) takes one by value
and evaluates `previous + interval < now` with the arguments in the order
current, interval, previous. Type, field and function names are ours.

The newtype has two independent supports. The same arithmetic on a plain
`NaiveDateTime` compiles to 357 bytes. The operator alone, compiled out of
line, equals `0x1570f30` outside relocations.

[Source controls](src/bin/forms.rs) change one property each:

| Form | Bytes | Differing outside relocations |
| --- | ---: | ---: |
| Same as `Cadence::tick` | 416 | 0 |
| Previous sample read first | 416 | 22 |
| Interval read after the previous sample | 416 | 8 |
| Current sample as left operand | 416 | 8 |
| Previous sample borrowed | 404 | |
| Plain `NaiveDateTime` | 357 | |

The form is sufficient, not unique. Replacing the checked `unwrap` with
`expect`, `unwrap_or` or `unwrap_unchecked`, or the `match` with `is_none() ||`,
also gave 416 equal bytes in scratch builds. The branch behind the second read
folds away, so the binary does not show how the source spelled it.

## Placement

[gate.py](gate.py) needs no compiler. It excludes the gate from its inputs.

| Offset | Operand | Prediction |
| --- | --- | --- |
| 0x4a, 0xa5, 0x111 | conversion, time sum, calendar sum | The one registered body with the callee's size and masked bytes, then its only `.got` slot |
| 0x149, 0x150, 0x157 | maximum date, fraction, seconds | The only copy of the twelve-byte literal in `.rodata` |

The registered callees are relocation-qualified, so their own nested operands
are not established here.

## Effect on dependents

The gate has three callers. The [rate configuration](../RE-012-node115-rate-config/README.md)
and [lock profile](../RE-012-node115-lock-profiles/README.md) probes were built
from the old and the new source. In the first, the only first-party differences
are the gate and the new operator. The second has none. Both replays print the
same report. The callers `0x47849c0` and `0x57d32a0` remain extent mismatches.

Behaviour is unchanged. The existing boundary tests pass with the sample
wrapped. They cover equality, one nanosecond past it, the `i64::MAX` cap and
calendar overflow.

## Reproduce

Rust 1.95.0 (59807616e) and cached dependencies. No captured program runs.

```bash
p=research/work-items/RE-012-node115-utc-cadence-order
for d in work/cadence-a work/cadence-b; do
  for b in utc-cadence forms; do
    CARGO_TARGET_DIR="$d" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
      --manifest-path "$p/Cargo.toml" --offline --locked --release --bin "$b"
  done
  python3 -B "$p/rebuild.py" "$d"
done
python3 -B "$p/gate.py"
python3 -B -m unittest discover -s tests -p test_node115_utc_cadence_order.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [Validation](validation.txt) records two builds, the controls and the source tests. `transport_integration` is excluded because it does not compile on main since e122cba20. `tcp_greeting_write` fails intermittently, with and without this change.
- Proof of change: [Records](records.json) hold the relocations, predictions and control sizes for the [unlinked](unlinked-code.bin) and [linked](linked-code.bin) images.
- Runtime logs: [Offline output](validation.txt). The captured node was only read statically.

No component gate changes. New code is MIT.
