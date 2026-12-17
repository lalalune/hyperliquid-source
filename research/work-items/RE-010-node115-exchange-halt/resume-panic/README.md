# RE-010 #3920 · Missing clearinghouse failure and argument dispatch

DEX registry, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 66dbd5054c4f34a0bae7632bb491814a567aa68d. Follow the three
[resume checks](../resume-links/) through their unwrap failure into
the [error formatter](../resume-debug/). No full gate requested.

## Reproduce

From repository root, Python 3.12, Capstone 5, GNU binutils 2.42,
rustc 1.95.0. Only newly compiled Rust tests execute. No Cargo
dependencies. The existing resume test catches a printed panic.

```sh
p=research/work-items/RE-010-node115-exchange-halt/resume-panic
for i in A B; do
  python3 -B "$p/check.py" resume-panic-$i > work/panic-$i.log &&
    cmp "$p/offline.log" work/panic-$i.log || exit 1
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Static evidence

[Log](offline.log) includes readelf FDE extents, compiler bytes,
relocations, full placed hex, raw caller arguments and the tag paths.
ELF VA minus file offset is 4096 for code, zero for literal bytes
and 8192 for the Location. All three caller copies pass tag 0x156,
43 bytes from 0x7d3212, vtable 0x648c5f8 and Location 0x648b9a8
(l1/src/dex_registry/clearinghouses.rs line 17 column 33). The
RELATIVE at 0x64df6a0 leads to 0x1680c30. Its six-byte template at
0x4304a5 places colon and space between arguments. The second helper
tail-dispatches through method +24, reaching 0x46ef6d0.

Drop 0x44e0810 tests 0x156 minus 0xf0 against 25 and jumps to
0x44e09ca. Tag 0x178 bypasses 0x160 and 0x16f and reaches the same
return. The replay checks instruction by instruction that neither
touches payload or calls out. Only 0x156 is the lookup temporary.

## Implementation and results

The Rust comparison uses resume_panic.rs with a transparent prefix
using Formatter::pad. Both scratch builds yielded identical logs.
Apply symbol or GOT slot minus relocation VA minus four, no masks.
These are observed addresses. Five displacement mutations and a
wrong method offset were rejected.

| Shared core candidate | Frame pointers | Raw equal | Placed |
|---|---|---:|---:|
| 0x1680c30..0x1680c82 | yes | 70/82 | 82/82 |
| 0x1687590..0x16875a3 | no | 15/19 | 19/19 |
| 0x1687260..0x1687270 | no | 16/16 | 16/16 |

Controller should retain existing overlaps including node115-std-1680c30.
No single build matches all three. Opposite settings yield 89, 24 and
21 bytes respectively. The comparison tests individual functions.

The lookup test composes the prior MIT comparison source and resume.rs
with lookup.rs replacing derived Debug. Both exchange layouts with
empty vectors and assets 0, 9999, 10000 and usize::MAX panic with
the complete target-derived text. The old build instead ends with
UnknownPdi. Existing hit, miss, disabled and bounds tests pass too.

## Limits

This is a comparison harness. The prior opaque Drop remains in the Rust
lookup, with two target paths checked separately. No full drop glue,
unwind, pad or panic engine equivalence, original type identity or new
first-party interval claimed. Next resolve the Once vtable methods on
the successful removal path and test their state transitions.
