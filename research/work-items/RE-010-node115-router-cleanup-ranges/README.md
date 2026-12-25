# RE-010 · Which timed calls share cleanup in the other three routers?

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison for action-dispatch, #3924 and #11364. Base
`4777e4091375cc1917d6a0fa6e9704853f30d3d7`. No change to byte coverage or gates.

## Observations

[frames.json](frames.json) retains three object hashes, the original and both
revised frame comparisons, raw cleanup tails and complete exception sections.
[replay.py](replay.py) checks the direct incoming calls, the complete FDEs
and all 92 signed PC-relative table entries per copy against the captured ELF.

| Entry | Incoming E8 | Table | FDE | LSDA | Raw text | Checked fields | Calls |
|---|---|---|---|---|---:|---:|---:|
| 0x54a2f90 | 0x56052ea | 0x92671c | 0x1353710 | 0x3ab6c0 | 2361/2664 | 100 | 99 |
| 0x54a3a00 | 0x56092d9 | 0x92688c | 0x1353764 | 0x3ab6e4 | 2361/2664 | 100 | 99 |
| 0x55faa80 | 0x551d1e4 | 0x927c78 | 0x135ef9c | 0x3b65e4 | 3947/4297 | 98 | 97 |

Offsets below are decimal from each entry, ends exclusive. On either outer
router the first clock at +89 has no landing pad. Calls at +2487 and +2546
share [2482,2551) → +2639. During cleanup the drop at +2645 is protected by
[2642,2650) → +2658 with the negative filter. Resume at +2653 has no pad.
On the second timed inner router the corresponding clocks are +71 and +3775.
The latter and +3829 share [3770,3834) → +4270. The drop at +4278 is in
[4273,4283) → +4291. Resume is at +4286. Every decoded call is contained
in exactly one call-site interval and reaches its expected landing or zero.

The bound destinations are 0x5c842e0 (clock), 0x5c84210 (subtraction),
0x5620aa0 (drop), 0x63f0a50 (resume) and 0x64df4c0 → 0x1680cab (termination).
The CIE at 0x103d604 uses slot 0x64efa28 → 0x5cad7b0. The role names are
inferred from Rust bindings. Address checks alone do not establish callee identity.

## Reconstruction and counterexamples

The independently authored [mode guard](../RE-010-node115-router-mode-guard/)
is combined with the borrowed argument for arm 28 from the
[outer pair](../RE-010-node115-timed-recording-routers-and-admission/) and
the 0xb70 context delta from the [second inner](../RE-010-node115-timed-router-second-instance/).
All three experiments retain identical unlinked function bodies. The 298
four-byte RELA fields are checked for symbol or method, offset, width, kind,
zero placeholder and addend -4 before applying the earlier per-copy bindings.
All 8,433 other bytes match. The placed comparisons give 9,625/9,625,
with zero raw-equal functions. The model's callees remain separate work.

1. Returning `Ok(*end)` ends the first protected range after ten bytes,
   excluding the subtraction in all three copies. The outer frame programs
   also contain four extra trailing DW_CFA_nop bytes.
2. The existing [checked elapsed helper](../RE-010-node115-dispatch-switches/unwind/elapsed.rs)
   allows unwinding. It restores the three call-site tables and yields an
   equal inner frame. The outer programs still have four extra nops.
3. Compiling the roots with `-Cno-redzone=yes` changes preceding code and
   object layout. The last frame now has the target padding. No padding
   bytes are masked or edited. The final object repeats byte for byte.

The comparison uses [unwind_compare_115.py](../../../tools/unwind_compare_115.py)
to resolve the CIE, personality, FDE range, CFA program and LSDA pointer.
It compares the complete exception sections including the three bytes after
each parsed table. Flipping one bit per compared CIE, CFA and parsed LSDA
byte rejects 403 changes. Tests also shorten a span, redirect a landing,
remove first-clock coverage and corrupt a termination slot, binding or body.

This establishes one compiler configuration consistent with the measured
frames. The original flags, precise clock implementation, cross-crate link
and general behavior on exceptions remain unknown. The elapsed model assumes
nonnegative readings. No node execution or whole-module identity claim.

## Offline replay

Use Linux x86-64, rustc 1.95.0 (LLVM 22.1.2), Python with Capstone, and
the pinned node in artifacts/node/115. Run from the repository root.

```sh
p=research/work-items/RE-010-node115-router-cleanup-ranges
python3 -B "$p/replay.py"
python3 -B -m unittest discover -s tests -p 'test_action_dispatch_router_cleanup_115.py'
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
