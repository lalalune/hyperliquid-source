# RE-006 #3911 · The initializer of the build mode text, 0x1568de0

- Component: `foundation`, first-party (`base/src/build_mode.rs`). Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is run.
- Toolchain: rustc 1.95.0, opt-level 3, thin LTO, overflow checks, x86-64 Linux.
- Claim: observation for the bytes, inference for the unit split. One window changes from unmatched to raw-equal. No gate change.

## Question

[transport-identity-closure](../RE-012-i3911-transport-identity-closure/README.md) lists one unmatched function that transport data points to:
0x1568de0 (2,364 bytes), the initializer of the cell 0x64f01c0. Transport reads that cell in its timed decoders and encoders.
[RE-015](../RE-015-node115-base-build-mode-arguments/README.md) had the right calls and frame, but 2,399 bytes and other registers. What is missing?

## Result

The source was right. The grouping of functions in codegen units was not.

| Checked against #115 | Result |
| --- | --- |
| Body | 2,364 of 2,364 bytes equal; the 54 relocation fields are placed without reading the window |
| Panic Locations | path, line and column equal: `base/src/build_mode.rs` 28:13 and 30:26, emitted by this build and not by a probe |
| FDE program, CIE, personality, LSDA, `.eh_frame_hdr` entry | equal ([unwind/results.tsv](unwind/results.tsv)) |

rustc reports the position of the `[` of an index expression. Column 26 is the bracket in `arg = arg[slash + 1..` at that nesting, and the
assertion stands two lines above. That supports the statements in lines 28 to 30, independently of the code bytes.

Fields by rule: `content` 42, `near` 9, `near-ref` 2, `census` 1. The first three are the rules of
[raw-equal wave 1](../RE-006-node115-transport-4of4-dec24-raw-equal-wave1/README.md). Two things are new in [verify.py](verify.py):

- `census`: `Args::next` of #115 has 204 bytes, this build compiles 214. The address comes from the
  [packet that compiled the other form](../RE-002-node115-thinlto-std-vendor-census/README.md), by the name of the symbol.
- `<String as Display>::fmt` has 63 equal copies, one per unit. The older rule took the copy that the standard library uses. Here the nearest
  other user decides, as for `near-ref`. The nearest copy would be another one, 0x1571480.

`near` and `near-ref` are guesses about link order. They agree with #115 in all 11 fields.

## The unit split

| `base` crate | Result |
| --- | --- |
| this module alone, 16 units | 2,399 bytes, other loop order |
| 24 added modules, 5 units | **equal** |
| the same modules, 2, 3, 4, 6, 8 or 16 units | 2,377 or 2,383 bytes |
| 24 modules, 5 units, and the slice written `arg[slash + 1..]` | 2,486 bytes |
| 24 modules, 5 units, shortening in a function that takes the `String` | 2,378 bytes, one landing pad more |

[units.rs](harness/base/src/units.rs) holds the added modules. They are unused and a build device: rustc merges the smallest units first, and
their number and size make it put the helpers of `Vec` in another unit. Of 49 combinations of module count, module size and unit count tried with
this source, one matches. The trials had the added modules inside `build_mode`; only the matching row was built again in this layout. What
gives the node this split is not known; its `base` crate is far larger.

## Limits

- `arg[slash + 1..arg.len()]` gives the bytes of #115 and `arg[slash + 1..]` does not, in every layout tried. The two mean the same. The end
  tells the compiler that the length fits in an `isize`; another call of `String::len` could do that too.
- Names are descriptive, except those in the texts and paths of #115.
- `src/node115-base/src/build_mode.rs` has the same function with the open range. It is not changed, because many packets pin that file.
- Behaviour is not tested here; see [build-mode-arg-selection](../RE-005-node115-build-mode-arg-selection/README.md).

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-build-mode-initializer
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # four builds, about 20 seconds
    python3 -m unittest tests/test_transport_4of4_dec24_build_mode_initializer_115.py

[offline.log](offline.log) is the output of the second command, run with `--write`.
