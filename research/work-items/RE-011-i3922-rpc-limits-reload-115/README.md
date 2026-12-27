# RE-011 #3922 · Reloading the RPC concurrency limits

Which logic does the EVM RPC limiter call at `0x175d26a` when the settings
file may have changed? The target is Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. The source and tool base is
`3a2ab957b183a2955a8848616ff36a956d078d9c`. The probe uses the locked
[foundation tracker harness](../RE-001-node115-foundation-tracker-reload-ring/harness/)
and its existing allocator and reporting boundaries. The MIT Rust probe
and verifier live here. The registry entry credits the generic tracker
to foundation, following the [inventory rule](../RE-011-i3922-evm-rpc-function-inventory/README.md)
and its constructor at `0x16e5710`. The caller belongs to EVM RPC.

## Observations

* The direct call in `[0x175d250,0x175d4f2)` enters the complete
  `[0x16e5ba0,0x16e5e20)` FDE. Its clock and cadence calls precede
  `modified_time`. The comparison at offsets `+0x8a..+0xb6` orders a
  signed date, then unsigned seconds and subseconds. Equality skips the read.
* `0x16e5c67` calls the [registered reader](../RE-001-node115-foundation-tracker-load-or-default/README.md)
  at `0x1740070` with the destination at `rsp+0x80`. The reader saves
  RDI in RBX. Error paths write a word at `+8` and store the 64-bit tag
  1 at `0x1740227` or `0x17402a1`. Success paths write four words at
  `+8..+0x28` and store tag 0 at `0x17402cb` or `0x1740378`.
  The consumer compares **one byte** against zero at `0x16e5c6c`.
* Nonzero selects the error report and replacement of the previous error
  at `self+0x50`. Zero branches to `+0x199`, copies 32 bytes to
  `self+0x18`, replaces the timestamp at `self+0x58`, clears the saved
  error, checks the argument cache and returns true. The distinct cleanup
  stores are at `+0x230` and `+0x23f`.
* The [earlier comparison](../RE-001-node115-foundation-tracker-load-or-default/README.md)
  agreed on 557 of the 560 bytes outside relocation fields. A second local
  probe using a two-case u8 enum agreed on 558, comparing against 1 and
  inverting the branch. Reading a u64 tag through a byte cast reproduced
  the branch but ordered the two cleanup blocks differently.

## Inference and limits

[probe.rs](probe.rs) models the observed eight-byte status as a boolean
and seven high zero bytes. Its own reader constructor initializes all eight
and constructs exactly one active union field. No foreign bytes are cast to
a Rust boolean. The field types and the original Rust spelling are inferred.
The wrapper is a compile boundary for the independently compared reader.
No reader implementation, allocator, clock, filesystem operation or logging
runtime is claimed here. The full component identity gate remains open.
The next independent comparison is the remaining RPC call adapter and the
state-override and driver paths reached from it.

## Evidence

- Change types: non-ui
- Proof of change: [records.json](records.json) records the complete function, source symbol, raw mismatch offsets, 20 actual RELA fields, observed placements, control and both unwind records. [reload.bin](reload.bin) is the untouched compiler body. [placed.bin](placed.bin) is calculated only from that object and the checked address table. Each four-byte field uses the mapped symbol address (or GOT slot) plus its signed addend minus the address of the field. No instruction relaxation or other text edit is used. The verifier checks the GOT targets, direct reader and display starts, format objects, Once data, source location, vtable and unwind import. Placement uses known #115 addresses and does not predict the full linker layout.
- Test results: Two clean offline builds reproduced the body and relocation inventory. The unplaced result agrees on 561/640 bytes and all 560 outside the fields. The placed result agrees on 640/640. The CIE, personality, LSDA, types, filters and nine call sites agree. The object FDE has four additional terminal DW_CFA_nop bytes. Only those bytes are excluded for the CFA comparison. [non-strict.bin](non-strict.bin) is a fresh build with `>=`, which fails at `+0x8f`, `+0x9b` and `+0xa7`. Eight further corruption checks reject.
- Runtime logs: [offline.log](offline.log) records the static check on macOS arm64 with Python 3.12.14. The builds used cargo 1.95.0, rustc 1.95.0 (59807616e), LLVM 22.1.2, ThinLTO, the harness release profile and the Linux x86-64 target. The captured executable was only read as data.

## Reproduction

From the repository root with the 1.95.0 toolchain and its Linux target installed,
run the following. The verifier needs no cargo installation for the default check.
[build.py](build.py) lists the complete compiler flags. The linker command
is `true`. Only the compiler objects are inspected.

```sh
d=research/work-items/RE-011-i3922-rpc-limits-reload-115
python3 -B "$d/verify.py"
export PATH="$(dirname "$(rustup which --toolchain 1.95.0 rustc)"):$PATH"
CARGO_BUILD_JOBS=2 python3 -B "$d/verify.py" --rebuild > work/limits-reload.log
cmp "$d/offline.log" work/limits-reload.log
python3 -B tests/test_i3922_rpc_limits_reload_115.py
```

Use `--write` to regenerate the comparison outputs from two fresh builds
and the timestamp control. Scratch directory names affect two crate IDs and
the anonymous literal labels. Their disambiguators are stripped for the
record comparison. The literal bytes and symbol roles are checked independently.
