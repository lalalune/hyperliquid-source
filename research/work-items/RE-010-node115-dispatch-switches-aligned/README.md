# RE-010 #3924 · Exact-extent alignment of all three #115 action-dispatch switches

The input is `artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses below are linked virtual addresses. The binary was read as data.
Only independently authored Rust test code was executed.

## Question and scope

The earlier `RE-010-node115-dispatch-switches` packet aligned the central
router (`0x2bda7c0`, 2,661 bytes) but left both inner routers
(`0x2bdbaa0` direct, 4,293 vs 4,173 bytes; `0x55f99b0` timed, 4,297 vs 4,177
bytes) with a 120-byte extent mismatch, a 296- vs 280-byte stack frame, and
four displaced key/timer stack slots documented in `router-stack/README.md`.

This additive packet reproduces all three complete FDE extents simultaneously
from clean safe Rust (`dispatch_aligned.rs`, `roots.rs`, `slots.rs`) without
mutating the pinned inputs of `RE-010-node115-dispatch-switches` or its
subpackets.

| Switch | Target FDE, end excluded | Table VA | Target bytes | Rust bytes | Raw equal | Non-reloc equal | Relocs |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| Central | `0x2bda7c0..0x2bdb225` | `0x609f00` | 2,661 | 2,661 | 2,355 | 2,261 / 2,261 | 100 |
| Direct MultiSig | `0x2bdbaa0..0x2bdcb65` | `0x60a360` | 4,293 | 4,293 | 3,916 | 3,896 / 3,901 | 98 |
| Timed | `0x55f99b0..0x55faa79` | `0x927b08` | 4,297 | 4,297 | 3,942 | 3,900 / 3,905 | 98 |

## Key findings

* **Exact `Result<Resp, Error>` return carrier and `Drop` glue:** Returning
  `Result<Resp, Error>` (with `#[repr(u8)] enum Resp { Other([u128; 7]), Ok = 14 }`
  and non-trivial `Drop` on both `Resp` and `Error` in `slots.rs`) causes
  `rustc 1.95.0` to emit the single outline `core::ptr::drop_in_place` cleanup
  call matching `0x2c820a0` / `0x5620aa0` while enabling native `.map(|()| C::ok())`
  and `?` lowering on the `Result<(), Error>` arms.
* **Exact 280-byte (`0x118`) stack frame with zero stack-coloring translations:**
  Binding `let user = *u;` before `c.<arm>(user, v).map(|()| C::ok())` on arms
  41 (`validator_sign_withdrawal`), 47 (`vote_eth_finalized_withdrawal`), and
  74 (`bole`) extends the 20-byte key lifetime past the `.map()` output write,
  preventing LLVM `StackColoring` from aliasing `user` with the 112-byte output
  buffer at `[rsp + 0x70]`. Every stack offset now matches target natively:
  key at `[rsp + 0xf0]` for arms 41/47/74, key at `[rsp]` for arm 63, and
  `start`/`now` at `[rsp + 0xf0]`/`[rsp + 0x108]`.
* **Exact 120-byte extent resolution:** Wrapping the `match` in an
  `#[inline(always)] fn body` returning `Result<C::Ok, C::Error>`, using `?`
  on arm 61 (`CWithdraw`), `.map(|()| C::ok())` on arms 63 (`CUserModify`), 64
  (`ReassessFees`) and the unguarded `Result<(), Error>` arms, and isolating
  arm 75 (`SendToEvmWithData`) in `#[inline(always)] fn send_to_evm_with_data_guarded`
  recovers the exact FDE lengths (4,293 B and 4,297 B), all 92 exact jump-table
  relative offsets on all three switches (276/276), and 100% of relocation
  offsets and destination VAs (100 central, 98 direct + local recursion `+0xda4`,
  98 timed + local recursion `+0xda8`).
* **Sole remaining 5-byte non-relocation difference in `direct` and `timed`:**
  In `direct` (`+0x333..+0x33e`, diff offsets `0x334, 0x335, 0x336, 0x33a, 0x33b`)
  and `timed` (`+0x31f..+0x32a`, diff offsets `0x320, 0x321, 0x322, 0x326, 0x327`),
  arm 75's `cmp word ptr [rsp], 0x1a2` branch emits `je <ok_a>; jmp <err_join>`
  instead of target's `jne <err_join>; jmp <ok_b>`, where both `<ok_a>`
  (`+0x647`/`+0x633`) and `<ok_b>` (`+0x1087`/`+0x108b`) execute the identical
  sequence `mov al, 0xe; jmp <ok_join>`. Because of these 5 bytes,
  `relocation_qualified` remains `false` for `direct` and `timed`, so
  `research/byte-windows.json` is left untouched (preserving the registry's
  100% relocation-qualified invariant) until the 5-byte polarity difference is
  eliminated.

## Rebuilding and falsification

Run from the repository root with `rustc 1.95.0`, Python 3, and Capstone 5:

```sh
python3 research/work-items/RE-010-node115-dispatch-switches-aligned/verify.py
python3 -m unittest -v tests.test_action_dispatch_switches_aligned_115
(cd research/work-items/RE-010-node115-dispatch-switches-aligned && sha256sum -c MANIFEST.sha256)
```

`verify.py` performs two independent fresh builds to assert determinism, runs
the Rust test suite (`cases.rs`), verifies all 276 jump-table entries and zero
stack-coloring substitutions, checks every relocation offset and resolved target
VA across all three switches, and explicitly verifies the arm-75 branch-polarity
pair. `tests/test_action_dispatch_switches_aligned_115.py` adds negative
controls for wrong digest, opcode bit-flips on all three switches, masked
operand corruption on all three switches, mid-instruction jump-table edges,
arm-28 low-byte loading, and native stack-slot offsets without translation.

## Limits and open gaps

* `direct` and `timed` retain the 5-byte arm-75 branch polarity difference and
  therefore are not relocation-qualified (`relocation_qualified: false`).
* Downstream callee implementations, linked data sections, unwind metadata,
  module identity gate (`research/progress.json`), and whole-node equivalence
  remain open.

## Evidence

Change types: non-ui

Test results: See `validation.txt` for offline verification logs against
`artifacts/node/115/hl-node` (`a6e2897c...`) on Linux x86-64.

Proof of change: Both `direct` (`0x2bdbaa0`, 4,293 B) and `timed` (`0x55f99b0`,
4,297 B) resolve their 120-byte extent mismatches and all four displaced stack
slots to exact FDE extent (3,896/3,901 and 3,900/3,905 non-relocation bytes
equal; 100% of 276 jump-table offsets and 296 relocations + 2 recursion calls
matched). `research/byte-windows.json` retains the prior entries unchanged
pending closure of the 5-byte arm-75 branch polarity diff.

Runtime logs: `validation.txt` records local offline verifier, Rust test, and
Python unittest execution. No captured executable, chain calls, or network
were used.
