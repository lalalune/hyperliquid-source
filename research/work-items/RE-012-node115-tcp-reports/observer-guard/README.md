# RE-012 #3911 | What does the shared TCP reporter guard initialize?

Transport, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 0894ba0888be6a74b1d55c74529d41a5f712f5ec. Static ELF VAs.

## Evidence

- Change types: non-ui
- Test results: Two identical rustc 1.95.0 (59807616e) objects, one synthetic first-use test, 18 byte mutations, shifted call operand and wrong table destination checked in Python 3.12.3.
- Proof of change: [Records](results.json) bind the two TCP task constructors to the [LU consumer](../../RE-001-node115-lu-vtable-consumers/README.md) via compiler Once table order, location and first-use branch. The existing optional Reports configuration in net-utils cannot explain this guard.
- Runtime logs: [Offline log](offline.log). Only the independent Rust test runs. No captured execution.

## Reproduce

Run from repository root on Linux x86-64. The replay invokes rustc +1.95.0
--edition=2021 -O for both library objects and a separate --test build.
Only the sysroot is required.

```bash
p=research/work-items/RE-012-node115-tcp-reports/observer-guard
python3 -B "$p/replay.py" >"$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations

After the boxed copy, checks at 0x47809f6 and 0x478340f read
0x64f03d8 (initial 3). Zero jumps straight to spawn preparation.
Nonzero reaches 0x4780a3d or 0x4783456. Both use 0x6401480
(base/src/lu.rs line 215 column 36), table 0x6401200 and Once
via 0x64df9f0. Both rejoin before calling 0x15d6730.
Compiler guard bytes [15,64) placed at those slow paths agree
45/49 and 49/49. Traffic stack displacements at offsets 3,9,14,40
are eight smaller. These slices receive no window credit.

The table's +24 shim calls its +32 callback 0x15d2fb0. A single
PLT32 field at +12 placed without masking improves 14/18 to 18/18
with one hit across 68 same-length FDEs. Propose [0x15d8690,0x15d86a2)
as rust-core FnOnce shim, [placed.hex](placed.hex) offset zero.

The callback constructs two format argument pairs using the descriptor
at 0x6401498 first, then four bytes at 0x45a024 or 0x45a174.
The compiler format template agrees at 0x439955. The 168-byte task
initializations carry 1.0 then 30.0 as f64 bit patterns before
0x15d308b and 0x15d314b call the same spawn helper. The test checks
both names and bits against ELF data and rejects reversed or repeated
traces. This supports shared observer setup before the first reporter
submission. It does not establish time units or executor behavior.

## Remaining gaps

The compile-only submission boundary omits boxing and task execution.
Callback 377 versus 535 bytes remains unequal. No claim for complete
initializer, poll, unwinding or component gates. Next recover the
168-byte observer construction and compare both allocation failure paths.
