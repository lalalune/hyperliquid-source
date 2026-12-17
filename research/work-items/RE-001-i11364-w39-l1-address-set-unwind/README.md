# RE-001 / #11364 / #3929: l1-shared address-set unwind rebuild

Worker 39; component `l1-shared` only. Target: Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static inspection only; neither captured nor freshly compiled executable ran.
New Python is MIT. Rust is reused read-only from the existing MIT
`RE-010-node115-chain-ext-address-sets/probe` packet, not inferred source copied
from the target. Source/reference commits and the latest-origin address-reference
search are in `scope.json`; all build/parser inputs have hashes in
`measurements.json`. Relevant source/parser files were unchanged against fetched
origin/main `5978c354e7b99cf9945660656bae326472edcff3`.

## Bounded question and observations

Do the established three initializer body matches also reproduce their unwinding
and cleanup metadata? Yes, under the explicit address normalization below.
These are new selected-function unwind comparisons, not newly discovered functions
or new whole-component coverage. The shared CIE may serve many other functions.

| Function ELF VA extent | FDE VA | LSDA VA | Result |
| --- | --- | --- | --- |
| `0x46e7ff0..0x46e83b8` | `0x12bdb50` | `0x348e68` | normalized FDE equal; raw LSDA equal |
| `0x46e83c0..0x46e8788` | `0x12bdba4` | `0x348ea8` | normalized FDE equal; raw LSDA equal |
| `0x46e87c0..0x46e8b88` | `0x12bdbf8` | `0x348ee8` | normalized FDE equal; raw LSDA equal |

Machine-readable coordinates, including file offsets and compiled symbol/VA
bindings, are authoritative in `measurements.json`. Each 968-byte body matches
all 916 bytes outside its thirteen four-byte relocation fields; the existing
verifier additionally checks calls, memcmp slots, embedded keys and cleanup
slots on both sides. The body is not raw equal (51 differing bytes each).
Two independently rebuilt complete probe ELFs are byte-identical.

All three FDEs are 84 bytes (252 unique bytes). Their full call-frame programs,
including padding, are byte-identical. Each FDE has ten raw differing bytes,
all inside the following zero-based record fields, the only FDE normalization:

- `[4,8)`: backward CIE reference; decoded to the CIE compared here.
- `[8,12)`: PC-relative function start; bound to the body and full 968-byte range.
- `[17,21)`: PC-relative LSDA pointer; bound to the LSDA compared here.

The single shared CIE is 32 bytes, augmentation `zPLR`, code alignment 1,
data alignment -8. Four raw bytes differ: `[19,23)`, its indirect PC-relative
personality-slot pointer. Only those four bytes are normalized. The target
slot `0x64efa28` resolves by `R_X86_64_RELATIVE` addend to `0x5cad7b0`;
the rebuilt slot resolves to its `rust_eh_personality` symbol. Original slot
contents and relocation addends are separately retained: RELA resolution must
not assume that disk slot contents already hold the runtime address.
This establishes pointer bindings, not personality implementation equivalence.

Each LSDA has 61 payload bytes and three trailing zero alignment bytes, all
64 raw bytes equal, with **no normalization**. Each has nine call sites (27
total), a 51-byte ULEB call-site table, a single action `(filter=-1, link=0)`,
no positive type entries, and an empty exception-specification list. The four
insertion call sites land at function-relative offset 941 (`0x3ad`); the
cleanup call site at offset 944 lands at 962 (`0x3c2`) with action index 1.
Raw records, complete decoded call-site tuples and difference offsets are kept
in the JSON. No adjacent table bytes are counted beyond the explicit padding.

## Replay and checks

From repository root:

```sh
python3 research/work-items/RE-001-i11364-w39-l1-address-set-unwind/replay.py
(cd research/work-items/RE-001-i11364-w39-l1-address-set-unwind && sha256sum -c MANIFEST.sha256)
```

The default replay makes two fresh builds in temporary directories inside this
packet, removes them, and fails on committed-measurement drift. `--write`
regenerates measurements. Requires installed Rust 1.95.0, Python and a Linux
linker; builds are offline/locked with `-j 2`. Exact command template, input
hashes and tool versions are in the JSON: rustc 1.95.0 / LLVM 22.1.2,
Cargo 1.95.0, GCC 13.3.0, binutils 2.42, Python 3.12.3. The existing profile is
opt-level 2, no LTO, 16 codegen units, overflow checks enabled; default unwind
panic strategy. Builds execute only compiler/linker tooling.

Focused checks pass: full-body binding and existing callee/key checks; two-build
identity; raw/normalized record comparisons; 18 unwind controls (per function:
range, frame-program, CIE CFA and LSDA call-site mutations, truncated LSDA,
invalid table length), plus existing body corruption/missing-mask controls.
`validation.txt` records the final replay. `make doctor` and
`make verify` passed; verbose logs are under `work/w39-{doctor,verify}.log`.
Doctor reports analysis ready but exact rebuild readiness false, missing full
Cargo/dependency/compiler provenance and integrated implementation evidence.
Full suite/catalogue checks are assigned to the coordinator. No inventory or
literal interpretation changed, so `make reproduce` was not needed.

During development two overstrict parser assumptions failed: equality between
RELA addend and on-disk slot, and section lookup including nonallocated sections
at address zero. Both were corrected explicitly. An initial CIE pointer mask
started one byte too early; normalization failed until corrected to `[19,23)`.
These were checker-development failures, not hidden target disagreements.

## Limits and next question

Names retain the prior packet's inference; the native set names and their
application meanings are not recovered here. Exact exception behavior was not
executed. Shared helper bodies, personality implementation identity, full
relocation/data closure, `.eh_frame_hdr` reconstruction and the whole ELF remain
outside this packet. Matching unwind tables alone cannot distinguish these
three functions: their separate body/key bindings are essential. No component
or issue completion claim is made. Next: apply the same rebuild-backed comparison
to another l1-shared body family with a different cleanup shape.
