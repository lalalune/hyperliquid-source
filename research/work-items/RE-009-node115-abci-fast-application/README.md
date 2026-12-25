# RE-009 #3923 · Monitored block application and depth cleanup

Component `abci`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source revision `40f329ca2ad8ed0e4ccdc754648acb81fec17af8`.
This is an offline behavioral comparison. The implementation and tests are
independent MIT Rust. No captured executable ran.

## What changed

The [primary packet](../RE-009-i3923-apply-block-emulation-115/README.md)
interpreted the smaller body and compared its callee set with the larger one.
The larger body now has its own differential replay and Rust entry point,
[`apply_block_timed_115`](../../../src/node115-abci/src/apply_block_115.rs).
The two paths share block validation, preparation, application, replay and
quorum handling, pruning, post-apply and return construction. The monitored
path additionally exposes the clock, the observer state word and a mutable
checkpoint through `TimedApplyBlockHooks115`. Both paths now release a live
depth guard if a Rust hook unwinds. Previously, a panic from `begin_block`
in normal mode left the modeled depth incremented.

## Observed boundaries

Addresses are ELF virtual addresses. [sites.json](sites.json) records the raw
CIEs, FDEs and language-specific data areas (LSDAs), every call instruction,
its destination, an indirect slot where applicable, the cleanup landing pad
and action, and all unreached instruction addresses. The two register-based
UTC calls use the previously loaded slot `0x64e0990`. Replay checks each
actual destination against the call-site record.

| Entry and exclusive end | Caller → call | Bytes | LSDA | Calls | Instructions | Regular paths | Including cleanup |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: |
| `0x5a04e40..0x5a065f8` | `0x56185e0` → `0x5618630` | 6,072 | `0x3e32e0` | 69 | 1,183 | 1,018 | 1,126 |
| `0x5a06600..0x5a07eb6` | `0x56186c0` → `0x5618710` | 6,326 | `0x3e33b0` | 75 | 1,247 | 1,066 | 1,190 |

The larger specialization takes its state pointer from `engine+0x450`, checks
the feature byte at `+0x170a` and the freeze option at `+0x1c58/+0x1c60`.
The smaller specialization uses `+0xb9a` and `+0x10e8/+0x10f0`. Replay
allocates disjoint storage for the larger state, poisons its old offsets,
and transfers only the common logical fields at the callback boundaries.
The five substituted helper destinations are `0x5483f50` (begin),
`0x54864a0` (deliver), `0x5486720` (end), `0x4e46e40` (diagnostic save)
and `0x5a08720` (post-apply). The same external fixture contracts apply.

### Checkpoint order

The entry clock runs even on guard failure. Four independent checks reload
the word at `state+0x12a0`. Only `0x8000000000000001` suppresses a call to
`0x5b2a130`. Each enabled call receives that observer address, its tag and
the same mutable checkpoint at `rsp+0x1b8`. The previous enabled recorder
updates that checkpoint. The [timer packet](../RE-008-abci-step-timer-115/README.md)
binds the clock and recorder stores. Tag 0 in the nested action helper owns
a separate checkpoint, outside the two bodies here.

| Site | Tag | After |
| --- | --- | --- |
| `0x5a067ec` | 1 BeginBlock | begin, before action allocation |
| `0x5a06b29` | 2 DeliverSignedActions | delivery, before pairing results |
| `0x5a06e11` | 3 EndBlock | end and any normal-mode depth release, before replay or quorum logic |
| `0x5a0784c` | 4 Commit | post-apply and freeze comparison, before return stores |

[samples.tsv](samples.tsv) contains the insertion index into the ordered
events, tag and two observed checkpoint words for every enabled call. A
dash records an empty trace. Bit 0 in the mask controls tag 1. Bits 1–3
control tags 2–4 respectively. All 16 masks are applied to every fixture.
The four synthetic present words exercise zero and the boundaries around
the absent word. These are branch probes only. No synthetic observer is
dereferenced in a real sampler. The modeled clock values are deterministic.

### Single-exception cleanup

The interpreter diverts a protected call to its decoded action-0 LSDA
landing pad with an exception in RAX and volatile registers invalidated.
It interprets the pad, records the ordered cleanup arguments, checks that
all 256 return bytes remain untouched and verifies the same exception at
`_Unwind_Resume`. It maps the TLS load and store in `0x150d9b0` to the
fixture's cell, interpreting its conditional saturating decrement directly.
The key `0x150bfd0` and drop helper both reference TP minus `0x640`.
GOT slot `0x64e0ba8` resolves to the drop helper.

[unwind.tsv](unwind.tsv) contains 90 primary and 118 monitored injections.
With three actions, failure in tag 2 first drops the delivery result and
accumulator, frees 120 bytes of indexed headers, then drops the begin
result and releases the depth guard. Tag 3 and 4 failures occur after
normal-mode release. Replay never acquires the guard. The original
allocation-error return models the diverging allocator boundary before
unwinding and still preserves the depth visible there.

## Validation

The [integration tests](../../../src/node115-abci/tests/apply_block_emulation_115.rs)
compare all 76 fixtures (56 successes and 20 failures) for the primary
body and 1,216 monitored combinations against the interpreted outcomes,
all eleven engine post-state fields, ordered events and hook arguments.
Across the three memory fills `0xa5`, `0x00` and `0xcc`, the interpreter
runs 228 primary and 3,648 monitored trials. Another test injects Rust
panics at 48 primary and 83 monitored hook boundaries and compares the
resulting TLS depth to the native cleanup traces, including nested depth,
saturation and replay. Native-only boundaries are marked with a dash.

[offline.log](offline.log) records five passing Rust tests, nine new
in-memory ELF corruption controls and twelve isolated Rust mutations.
The primary verification log also reproduced exactly, including 22 ELF
and 16 Rust controls. The new mutations cover clock selection, all four
steps, skipped updates, duplicate recording, depth leaks and double
release, replay cleanup and both prior history-split controls.

## Reproduce

Run from the repository root with the pinned artifact, Python 3.12, GNU
binutils 2.42, Rust and Cargo 1.95.0, and the locked Cargo cache. The
logged Boat run used a private copy of the apply files over the shared
`7f21f18d2f` build base. The primary verifier, interpreter, fixtures and
Cargo lock are unchanged between that base and the source revision above.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
P=research/work-items/RE-009-node115-abci-fast-application
Q=research/work-items/RE-009-i3923-apply-block-emulation-115
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/replay.py"
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test apply_block_emulation_115
python3 -B "$Q/verify.py" --check
python3 -B "$P/controls.py"
```

Only `replay.py --write` regenerates the three derived records. The two
mutation checks copy the crate to temporary storage before modifying Rust.

## Limits

The interpreter covers 35 of 37 and 39 of 41 protected ordinary call sites
with cleanup pads. Each body has two unobserved growth calls to `0x5962770`
and `0x59624d0` on these fixtures.
The full gap lists include padding, instructions after diverging calls,
unused cleanup branches and abort paths. The harness assumes successful
personality dispatch and cleanup callees. It does not simulate a second
exception during cleanup. Rust tests cover depth and callback behavior.
The external callee contracts, allocator, clock and diagnostic writes are
fixtures. The two large Rust bodies have no byte-match claim, normalization,
two-build comparison or progress gate here. The next question is whether
the call boundaries and live object layouts can also be reproduced in a
native Rust build of the complete bodies.
