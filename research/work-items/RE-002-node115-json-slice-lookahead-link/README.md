# RE-002 · JSON lookahead for a tagged enum

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Reproduce the [Wave 2](../RE-002-node115-thinlto-wave2-census/)
method at 0x1d76c80 with an independent [Rust probe](probe/src/main.rs).
It derives a two-case internally tagged enum and instantiates slice
deserialization through serde_path_to_error. Its two synthetic variants
only exercise the public dependency path. This probe makes no inference
about the full request schema or the original Cargo graph.

## Placement

Exclude all 833 measured bytes before collecting the eight disjoint
witnesses in the [report](linked-comparison.json).

* The 422-byte caller at 0x1f9d300 reaches the same 2,554-byte
  visitor on two paths, then calls the lookahead method and position
  fixer. Recover peek_error from this caller and error from the fixer.
  These select one of two 390-byte integer methods within 4 KiB.
  The comparison consumes no existing lookahead or integer placements.
* Recover three GOT slots through the [SliceRead parser](../RE-002-node115-serde-json-reserve-link/),
  [type error](../RE-002-node115-json-error-tables-link/) and
  [ParserNumber](../RE-002-node115-json-map-reader-link/) full bodies.
  Verify that the external caller uses the same string parser.
* Generate 33 case offsets from compiler references. Require each
  case to start at a decoded instruction and the full 132-byte table
  to have one aligned match in the read-only section.
* Require an Expected table with size 16, alignment 8 and the
  compiler's 25-byte formatter. Its literal must be exactly
  `variant identifier`. One table matches at 0x64241c0, with formatter
  0x26a1780 and literal 0x64131b. All four visitor references resolve
  there. The formatter is ancillary evidence and receives no credit.
  The earlier Wave 2 input alone left the formatter unresolved.
  A separate mixed-enum probe produced a 775-byte method.

## Checks

The pinned public dependency build reproduces the earlier 833-byte
compiler slice. The unlinked input agrees on 784 bytes. Applying five
PC32, five PLT32 and three GOTPCREL fields gives **833 of 833 bytes**
without masks. Both the CIE and relocated FDE agree. There is no LSDA.
All 41 alternative bindings fail with 127 differing bytes. Moving
each destination by eight gives 13 differences in 13 trials. Every
one-bit input mutation fails or invalidates a relocation. Each of
132 table-byte mutations and a one-byte start shift fail.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached crates from
the [probe lock](probe/Cargo.lock). The [offline log](offline.log)
contains separate build results.

```sh
set -e
p=research/work-items/RE-002-node115-json-slice-lookahead-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d/a"
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d/b"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Neither node nor probe was executed. Remaining serde_json code, the
full data layout, shared libraries and whole-ELF identity stay open.
