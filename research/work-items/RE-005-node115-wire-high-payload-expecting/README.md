# RE-005 · Clean payload expectation functions

Issue #3912, action-wire, worker action-wire-high. Target: Linux x86-64
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline: `bc5d627210bbb9e44033e56714891d74f35a49b7`.
All target addresses are original ELF virtual addresses. Static analysis only;
neither captured executable is run.

## Rule (g) repair

Nine registered payload error-description functions still used `placed.bin`
from older operand-placement packets. Their previous entries, including the
original evidence paths and hashes, are preserved in `prior-windows.json`.
This packet replaces their source and comparison evidence with unmodified
linked Rust bodies. It adds **zero windows and zero compared bytes**. It does
not withdraw or alter the original evidence packets.

The probe retains buffered MessagePack readers of the actual committed
`ScheduleCancelAction`, `TwapCancelAction`, `TwapOrderAction`,
`UsdClassTransferAction` and `SystemUsdClassTransferAction` types from
`src/node115-alt-trading-action-deserialize/src/payloads.rs`. Serde's derive
emits the descriptions. ThinLTO inlines `Visitor::expecting` into
`<T as serde_core::de::Expected>::fmt`; the latter is the linked STT_FUNC.
The probe does not construct machine code, inject target operands or rewrite
any compiled output. `bodies.bin` holds five whole linked functions (125 bytes).

| Payload | Target FDE starts | Complete bytes per FDE |
| --- | --- | ---: |
| ScheduleCancelAction | 0x4458150, 0x53d5bd0 | 25 |
| UsdClassTransferAction | 0x445cea0, 0x5941f90 | 25 |
| SystemUsdClassTransferAction | 0x4464ad0, 0x53d5d10 | 25 |
| TwapCancelAction | 0x4684830, 0x53d5c70 | 25 |
| TwapOrderAction | 0x53d6470 | 25 |

All starts are above the owned boundary 0x43055b0. Each complete target FDE
and compiled STT_FUNC is 25 bytes. Combined raw equality is 190/225 bytes;
all 189/189 non-relocation bytes agree. Nine relocation-qualified windows,
zero whole raw-equal windows. Replacing the placed records reduces raw-equal
credit; this is an evidence correction, not new coverage. CFI and LSDA agree.

## Rule (h) and controls

The only relocation in each compiled function is a four-byte R_X86_64_PC32
at offset 14. Both images have `lea rsi,[rip+disp32]` at that site. The
verifier resolves the source RELA symbol value and addend independently of
the target operand, checks both destinations in `.rodata`, and compares the
entire `struct <payload>` literal and immediate length. Each target copy is
checked independently, including those sharing a compiled function. Both
images also have a relocated zero-sized Expected vtable pointing to the body.

The final indirect tail uses the formatter's method at vtable offset 0x18.
It has no static relocation or concrete callee in this function. The dynamic
formatter receiver and whole transitive dispatch closure are not claimed.

Every replay rejects ten mutations per target: opcode, formatter method
offset, PC32 destination, length and same-length literal corruption in each
image. The separately derived `TwapOtherAction` has the same field shape and
description length as `TwapOrderAction`. Its compiled code passes the masked
comparison but fails the literal-destination check. This demonstrates why a
same-length body is insufficient to identify a payload. Offline tests also
reject shortened extents, wrong relocation offsets, widths and kinds.

`records.json` preserves the raw mismatch offsets, complete body hashes,
relocations and symbol values, both literal addresses, Expected vtables,
unwind comparisons, mutation results, negative compiled body and source hashes.
No payload decoder body or runtime behavior gains credit from this packet.
The component's complete FDE census, data/vtable closure and identity gate
remain open.

## Replay and evidence

Use Linux x86-64, Python 3.12 with pyelftools 0.33, GCC 13 and
`rustc 1.95.0 (59807616e 2026-04-14)`. The release profile is Rust 2021,
opt-level 3, ThinLTO, 16 codegen units, overflow checks and
tikv-jemallocator 0.6.0 with stats/profiling. The existing vote-drop packet's
ELF reader and workspace staging preserve relative dependency identities.
All dependencies are locked local paths; the lockfile has no registry source.

```sh
p=research/work-items/RE-005-node115-wire-high-payload-expecting
python3 "$p/verify.py"
python3 -m unittest -v tests.test_wire_high_payload_expecting_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier performs two builds with separate empty Cargo homes and output
trees, using `--offline --locked --target x86_64-unknown-linux-gnu` and
`--emit-relocs`. Both the unmodified body bytes and complete comparison records
must be identical. See `offline.log` for the two-build replay and focused tests,
and `checks.log` for repository validation. Only the reconstruction and test
tools are executed. The next question is which larger held payload reader can
be rebuilt with its actual callee and literal identities closed.

Latest replay on `06873047c6` reproduced both bodies and records unchanged.
The full repository suite is not green: the ABCI relocation packet reports
`placed.bin differs from rebuilt output`, also reproduced using the pre-change
action-wire registry. The eight-shard run was stopped after this failure; no
full-suite pass is claimed. Focused Python tests (5), empty-home crate tests (6),
artifact verification, reproduction, catalogue check and overlap check pass.
