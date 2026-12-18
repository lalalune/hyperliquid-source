# RE-010 · #3914 · Decimal w2 relocation and call audit

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison at `9acb202e982ee65cee82399439ac4a9204af4cfa`.
No registry or coverage change. The captured and rebuilt executables were
only read as data.

## Compiler object

A linked `ff 15` instruction does not distinguish GOTPCREL from GOTPCRELX.
The compiler archive supplies that distinction. In the [review observations](offline.log)
from #11558 revision `9df0875cd75923033d983b3a48370c1091e4199b`, the
three records give kind 41 for the first field. Both original builds and
the independent probe here produce the same wrapper object member.
Its ELF64 RELA records are:

| Offset in wrapper | Type | Addend | Referent |
| --- | --- | ---: | --- |
| +0x17 | 9, R_X86_64_GOTPCREL | -4 | scale_core |
| +0x47 | 4, R_X86_64_PLT32 | -4 | local Err112 drop section |
| +0xb4 | 4, R_X86_64_PLT32 | -4 | same section |

These are the probe's relocations. The linked node exposes instruction
operands and a dynamic RELATIVE record for the scaler slot. Its original
linker's input relocation types remain unknown.

## Schedule and its limits

The [prior probe](../RE-010-node115-decimal-w2-partial/README.md) still
builds a 293-byte wrapper at opt-level 2. It remains an extent mismatch.
[wrapper.rs](wrapper.rs) tests the eager fallback idea with a match on
the scaler result after error conversion. Two fresh builds at opt-level 3
retain the prior driver, lockfile and local crates. They reproduce the
297-byte linked wrapper SHA-256
`e3cace744163f7c35b573e20294b7859b00e9fea99de1783f64da7052bd1a835`.
Only the three four-byte fields above are masked.

| Complete .text FDE | Raw equal / 297 | Outside fields / 285 | Both direct calls |
| --- | ---: | ---: | --- |
| 0x274b760..0x274b889 | 289 | 285 | 0x277e390, 755-byte FDE |
| 0x57c70c0..0x57c71e9 | 288 | 285 | 0x57e1600, 842-byte FDE |

Both wrappers load mode 2 and call through slot `0x64e6468` to
`0x421e9d0`. On nonzero success, the value and tag 0x1a2 are stored
before dropping the fallback. On scaler error, after the second call site,
the tag 0xad at +0x103 **precedes** the final qword store to [rbx+8] at
+0x108. The zero branch has its own tag store at +0x118.

The wrappers share one scaler slot but their two direct destinations differ
between copies. The probe uses a single 601-byte drop helper. This precludes
a same-destination twin attribution. The [earlier drop comparison](../RE-010-node115-error-drop-copies/README.md)
covers `0x57e1600`. No callee credit is taken here. The probe's decimal
layout, scaler and errors are stand-ins. Wrapper agreement leaves helper
identity, original Rust types, ownership and linked placement open.

## Offline replay

With Python 3, GNU ar and Rust 1.95.0 installed, run from the repository root:

```sh
P=research/work-items/RE-010-i3914-decimal-w2-relocations
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[verify.py](verify.py) authenticates the previous packet, copies its probe
to temporary directories and runs `cargo +1.95.0 build --release --locked --offline`
on the original and two modified copies. The release profile retains 16
codegen units, overflow checks and no LTO. The replay requires no PR checkout.
It checks the emitted symbol references, FDE extents and resolved calls.
Controls include changing the actual object kind to 41 without changing any
code bytes, 855 outside-field mutations, nine mask removals and 36 changes
to displacement bytes. [offline.log](offline.log) retains the raw differences
in table order followed by the target pair comparison.
