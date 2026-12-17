# RE-004 #3908 · Which token amounts survive at 0x54e5da0?

Assets, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ca85f2c332. The assets mapped inventory left this interval
bracketed. One full .text FDE compared, one relocation-qualified match,
zero raw-equal bodies, zero unmatched roots. No gate change.

## Reproduce

From the repository root on x86-64 Linux with rustc 1.95.0, Python 3.12,
pyelftools 0.33 and GNU objdump, run

```sh
p=research/work-items/RE-004-token-amount-115
bash "$p/replay.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
b=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x54e5da0 --stop-address=0x54e5f90 "$b"
objdump -d -Mintel --start-address=0x54e7956 --stop-address=0x54e79a6 "$b"
objdump -d -Mintel --start-address=0x54eaa56 --stop-address=0x54eaaa6 "$b"
objdump -d -Mintel --start-address=0x421b2e0 --stop-address=0x421b42b "$b"
objdump -d -Mintel --start-address=0x3c087b0 --stop-address=0x3c08902 "$b"
make verify catalogue-check
```

[Replay](replay.sh) uses two existing locked manifests for vendored
tikv-jemallocator 0.6.0 and indexmap 2.7.1. These are build inputs.
The node's original crate graph is unknown. Rust edition 2024, optimization
3, overflow checks on, one codegen unit. Only independent tests execute.
[Output](offline.log) contains stdout including source and lock hashes.
[Raw records](census.json) include target bytes, both frames, exception
table, calls, helper comparisons and every relocation. [bodies.bin](bodies.bin)
is the complete unplaced object function.

## Observations

Linked VAs [0x54e5da0,0x54e5f87), file offset 0x54e4da0. Nine INT3
bytes precede the next start. E8 calls at 0x54e798a and 0x54eaa8a
have the same 52 preceding bytes, including result pointer RDI,
two string pointers RCX and R8, and loads into XMM0 and XMM2.
The result stores an owned 24-byte string at +0 and two doubles
at +24 and +32. Use x, y and z for incoming XMM0, XMM1 and XMM2.

* At 0x54e5db7 UCOMISD and JA choose x only for ordered x > 0.
  Otherwise the bit test at 0x54e5dc2 uses SETNS and SETE together.
  Only all-zero bits admit y with the original name. Every other y,
  including negative zero, selects a new name via the key in RDX
  and metadata at RSI+0x90. The amount stays y.
* The same zero test on z at 0x54e5e25 or the exact length-four
  little-endian comparison against 0x45505948 at 0x54e5e49 sends
  z to the separate output. This takes precedence even when both
  names are HYPE. Otherwise equal lengths and bcmp equality select
  ADDSD at 0x54e5eda. With different names the incoming name and z
  replace the selected pair only if its amount passes the positive-zero
  bit test at 0x54e5e86. The remaining paths clear the second amount.
* The token lookup uses slot 0x64e5050 to 0x421b2e0. Its own slot
  0x64e5a60 resolves to 0x3c087b0, testing membership at +0x18 and
  +0x38 in a 160-byte bucket. Tags 0 and 1 select a saturated
  10*index+side with a plus prefix (format record 0x430b45).
  Otherwise key zero returns USDC, and other keys require a valid
  344-byte row with string pointer and length at +56 and +64.

## Inferences and comparison

[amount.rs](amount.rs) models the ordered zero test via the midpoint of
a monotone f64 bit key. This is an inferred source expression. The
business meaning of the amounts and the upstream validation of nonfinite
inputs remain open. Rust tests exercise positive and negative zero, NaN,
a subnormal, case and length distinctions, HYPE priority, equal and
different names, both outcome sides, saturation and an invalid row panic.

An external declaration for the name lookup produced 477 bytes with a
call and shared return in place of the allocator tail jump. Compiling the
lookup in the same unit lets LLVM infer a noncapturing return buffer and
reproduces the tail jump. Both object builds give 460/487 raw bytes and
451/451 outside nine four-byte relocations. Each addend is -4. Placing
only those fields gives the complete target body. Fourteen controls
change five instruction bytes or one byte of each destination in turn.

| Object offsets | Binding checked |
| --- | --- |
| 0x71 | GOTPCREL to the token lookup above |
| 0xce | GOTPCREL to 0x64df9f8, GLOB_DAT bcmp |
| 0x10f, 0x172, 0x195, 0x1c7, 0x1db | GOTPCREL to 0x64df4a0, RELATIVE to 0x635de30, inferred sdallocx including the FF25 tail |
| 0x1bb, 0x1e3 | PLT32 to 0x63f0a50 via JUMP_SLOT 0x64ee178, _Unwind_Resume |

CFI instruction bytes and all 16 LSDA bytes match. The linked FDE
references its CIE, entry PC and LSDA. Personality and whole-ELF layout,
allocator identity and the external library bodies remain open. There is
no root vtable reference. A scan of equal-sized .text FDEs finds one
other copy, 0x2bfced0, with identical destinations. Only 0x54e5da0
is registered. No caller or helper credit. In this profile token_name
is 276 vs 331 bytes and side_of is 1350 vs 338. The separate
[RE-007 lookup](../RE-007-node115-risk-book-lookups/README.md) already
registers the latter address. Next check whether the allocator shim
and String clone inlining at 0x421b2e0 can be recovered in the same
build as the root.
