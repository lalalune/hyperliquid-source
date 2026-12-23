# RE-010 #3914 · Event context base generation and overlay

The `l1-shared` candidate in [context.rs](context.rs) rebuilds the complete
event-context calculation at Linux x86-64 node #115 ELF VA
`0x421dc00..0x421e171`. The target is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `979e2fa219541d989738686f494d3d5c00d0d557` supplies the
[reference trees and blobs](references.txt). This is a partial object
comparison. No new registered windows or gate changes are requested.

## What changed

[RE-005](../RE-005-node115-event-context-id/README.md) established the three
branches, the overlay rule, caller `0x2c574be` and a static model. Its
arithmetic implementation starts with four machine immediates. The source
candidate here generates those immediates using a seeded tuple hash. It
also brings the Uint and MessagePack preimages into one Rust caller for
a direct comparison against the complete unwind range.

## Observations

The [original and rebuilt bytes](records.json) cover the full target FDE
at `0x1297afc` and full candidate symbol. The verifier follows its reference
to CIE `0x103d604` and checks LSDA `0x332ce0`. Every x86 instruction
decodes and every branch stays on an instruction boundary in the respective
range. The common join at offset `0x263` begins appending input words.
The target has 309 instructions in 1,393 bytes. The candidate has
327 instructions in 1,435 bytes.

The multiplier `K = 0xf1357aea2e62a9c5` is loaded at `0x421dc26`.
The next four 64-bit immediate operands each equal the product of a short
decimal seed and K modulo 2^64.

| Immediate VA | Value | Seed |
| --- | --- | ---: |
| `0x421dc40` | `0x89abd75173154e28` | 8 |
| `0x421dc5f` | `0xea62407ff1ea5bb8` | 88 |
| `0x421dc7e` | `0xb1825c50e63ce358` | 888 |
| `0x421dc9d` | `0x78c3727a71762f98` | 8888 |

The arithmetic instructions from `0x421dc26` up to the jump at
`0x421dccd` match byte for byte, including all four rotates by 20 and
big-endian stores. This range is 167 bytes inside the caller.
For the entire 611-byte prefix, 586 bytes agree raw. Excluding only six
4-byte object call displacements at offsets `0x116`, `0x1bc`, `0x1da`,
`0x1ed`, `0x215` and `0x25c`, 585 of 587 bytes agree. The two residuals
are at `+0xe2` and `+0xe7`. Target unsigned `a > 0x19067a34` and
candidate `a >= 0x19067a35` take the same branch for every u64.
Both bytes remain unmasked.

There are eleven calls in each body. The first six include Uint adapter
`0x44e6af0`, indirect update, copy, finalize and deallocation slots
`0x64e0148`, `0x64df508`, `0x64e0150`, `0x64df4a0`, and the MessagePack
helper `0x38d3100`. Three more copies, cleanup and unwind follow.
The record pairs calls in execution-image order and validates relocation
types 4 and 9 with addend -4. Pairing to source symbols establishes a
correspondence only. Neither the slot contents nor complete helper bodies
are certified here.

## Interpretation and negative results

Starting from a seed, `rustc-hash` 2.1.0 on a 64-bit target adds each of
`(a, b, c)` and multiplies by K with wrapping arithmetic. Its finalization
rotates left by 20. Expanding this expression gives the observed shared
term `(a*K + b)*K` and each lane `((seed*K)*K + c + shared)*K` before
the rotation. This is an independently reproducible source form. The
target's exact dependency revision and original type names remain unknown.
Vendored 2.1.1 rotates by 26 and changes the first lane on all 274 arithmetic
oracle rows.

The variable-length overlay differs starting at the join. The candidate
uses additional branches for leading-zero counts and separate byte-width
length calculations. The +42 byte difference also moves the cleanup entry
from `+0x551` to `+0x57b`. The [earlier build](without-incremental.json)
without a fresh incremental cache produced a shorter 1,192-byte function
with a different frame and register allocation. Neither compiler variant
qualifies for full-window credit. No normalized match is inferred from
a length mismatch.

## Reproduce

From the repository root with the pinned Rust 1.95.0 toolchain and the
`x86_64-unknown-linux-gnu` standard library installed, use GNU binutils
(verified 2.47.20260726), Python 3, Capstone 5.0.7 and pyelftools 0.33.

```sh
export PATH=/opt/homebrew/opt/rustup/bin:/opt/homebrew/opt/binutils/bin:$PATH
export CARGO_BUILD_JOBS=1
p=research/work-items/RE-010-i3914-pair23-A-event-context
shasum -a 256 -c "$p/MANIFEST.sha256"
bash "$p/replay.sh"
```

[replay.sh](replay.sh) uses rustc directly, without constructing a Cargo
graph. It stages the MIT Uint encoder from
[the earlier adapter](../RE-001-i3914-l1-shared-rebuild-uint-triple/candidate.rs).
The new adapter uses a fixed token array, and the MessagePack helper uses
the prior model's bounded buffer. These choices recover the input bytes,
without attempting to match helper allocation and failure paths. Host
tests use the system allocator. Linux object generation uses the vendored
Rust jemalloc bindings with prefixed symbols. Native allocator linkage and
a Linux executable are outside this comparison. The two builds use separate
empty incremental caches, ThinLTO, opt-level 3, overflow checks, and one
codegen unit. To reproduce the earlier negative, omit the incremental
option and select the corresponding object from the resulting archive.
The reference hashes cover real source trees and the direct compiler
invocations pin the selected inputs. No captured node or visor code runs.

## Verification and remaining work

[Offline results](offline.log) include 20 frozen target emulation cases from
[the retained vectors](../RE-010-node115-l1-shared-behavior-emulation/vectors.tsv),
613 independent specification rows, and 8,505 additional comparisons
against the existing model across all payload lengths and the four threshold
neighborhoods. Only the first set originates from #115 emulation. The
other sets test consistency. The three groups pass. [compare.py](compare.py)
checks both object sections and relocations, rejects seed and threshold
mutations, missing and shifted relocations and a truncated body, and
reproduces the archived JSON. Both fresh builds yielded the same candidate
section SHA-256 `a883fe7e854ebbc39f0cc899aa8e668904bad389b1382d9aca88081407abe0b7`.

The next question is which leading-zero loop produces the target's
shared pointer and count selection after the second byte without the
candidate's per-length jumps. Link destinations, helper failure behavior,
whole-function equality and the component denominator remain open.
