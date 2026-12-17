# RE-010 #3924 • Reply lifetime across timing calls

Action dispatch, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 69fbe71eb6183cdbf7a114abd5f3439d323d37c7. Static comparison.

## Reproduce

From the repository root with Python 3, Capstone 5.0.7 and rustc 1.95.0
(59807616e), edition 2021, opt-level 3 and overflow checks on, run

```sh
q=research/work-items/RE-010-node115-dispatch-switches/unwind
sha256sum -c "$q/inputs.sha256"
python3 -B "$q/check.py" > "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The baseline parent roots.rs elapsed stub always returned the end reading.
Its call was outside the protected interval in every router. Replay builds
the baseline including five synthetic tests, then substitutes elapsed.rs
in a temporary Rust harness twice. This uses checked duration subtraction
and reverses the operands on a negative interval. The compiler retains a
possible unwind edge. The harness models nonnegative readings only.
RE-002-node115-timespec-arithmetic-source independently identifies the
target subtraction at 0x5c84210. No helper identity claim here.

| ELF VA range, exclusive end | LSDA VA | Raw LSDA before | After |
|---|---|---|---|
| 0x2bda7c0..0x2bdb225 | 0x26b0d0 | 35/36 | 36/36 |
| 0x2bdbaa0..0x2bdcb65 | 0x26b0f4 | 24/40 | 25/40 |
| 0x55f99b0..0x55faa79 | 0x3b65bc | 24/40 | 25/40 |

tables.json retains FDEs, CIE bytes, exception tables including trailing
zeros, decoded function-relative rows [start,end,pad,action], calls and
cleanup bytes. Zero pad means no cleanup, null means outside all rows.
The checker follows the header and PC-relative FDE references and the
object frame relocations. Both end clock and subtraction now land on
the same cleanup. The initial clock and handler calls have no such pad.
Release during unwind has its own action leading to the final indirect
call. Flipping the cleanup destination or filter fails independently.
The central FDE instruction stream including padding agrees in all 63
bytes after the 21-byte header and augmentation. No masks or placement.

All three object text sections remain byte-for-byte unchanged from the
baseline. An exploratory separate-crate helper added a GOT call byte,
and removing the argument observation changed call ABI optimization.
Neither variant is used. The inner bodies remain 120 bytes short each.
No captured execution, whole-frame equality, registry or gate request.
Next resolve the two release branches beyond the reply drop hook.
