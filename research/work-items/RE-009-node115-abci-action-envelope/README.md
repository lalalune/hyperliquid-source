# RE-009 #3923 · Bytes requested by the ABCI action observer

Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 02b1cabfda. Static analysis and independent Rust only.

## Evidence

At 0x22ecfa1 the live action path calls the [wrapped handler](../RE-010-node115-wrapped-action-caller/README.md).
On return it tests the pointer at exchange +0x4278. Zero skips to 0x22ed025.
Otherwise 0x22ecfcd passes the action pointer through GOT slot 0x64e4f28,
whose RELATIVE addend is 0x38d91b0. Result tag 418 permits the indirect call
at 0x22ed00f. That call gets the address copy at rsp+0x1b0, whether the wrapped
reply tag equals 15, and the **length** of the returned vector in RCX.
The vector pointer goes to deallocation. The caller does not pass its contents
to the slot at +0x20. A different envelope result tag branches to 0x22ed0f7
and the unwrap failure with Location state.rs:460:78. The callback implementation
and its other possible uses remain unknown.

The same GOT call occurs at 0x5484f79, 0x5485839 and 0x38d8a3f. These four
specific call sites are checked, without claiming an exhaustive indirect xref
search. This envelope belongs in action-wire, with no separate ABCI credit.

## Layout inferred from 0x38d91b0 through 0x38d96b7

The input at +0x10 goes to 0x36c5720 first. A result other than 418 takes
0x38d9426 and propagates the error. Success supplies the final variable suffix.
The order below follows the stores in [the probe](probe.rs) and the complete
FDE comparison.

| Input offset | Output on success | Native evidence |
| --- | --- | --- |
| +0x100 and +0x120 | Two groups, each four big-endian u64s in reverse limb order | Loads 0x38d9270 onward, BSWAPs from 0x38d92e1 |
| +0x140 | One unchanged byte | 0x38d9330 |
| +0x148 | Big-endian u64 | 0x38d938f |
| +0x150 | If equal to 1, byte 1 followed by the 20 bytes at +0x151. Otherwise byte 0 | 0x38d93ae, 0x38d93ce, 0x38d93fb, 0x38d948f |
| +0x165 | Flag byte | 0x38d94b5 |
| +0 and +8 | Presence byte and, when present, a big-endian u64 | 0x38d94c7, 0x38d950a, 0x38d9531 |
| Child output | Bytes without a length prefix | 0x38d9548 through 0x38d9569 |

Thus the observed length includes 76, 84, 96 or 104 bytes before the suffix.
The names nonce and deadline follow the batch and wrapped caller probes.
The mutable borrow, Boolean, option type, status variants and limb types are
layout hypotheses. No meaning is assigned to the opaque prefix. Noncanonical
presence bytes are branch controls, with no claim that valid inputs use them.

## Implementation and comparison

Two fresh Rust object builds agree. [census.json](census.json) records source
and target hashes, STT_FUNC sizes, every RELA and destination, raw difference
offsets, CFI and LSDA. [bodies.bin](bodies.bin) holds the unplaced compiler
output including five rejected builds. Each operand is four bytes with addend
-4, PLT32 for direct calls or GOTPCREL for indirect calls. Only these fields
are excluded. Substituting measured destinations reproduces every byte.
This is a placement check using the captured image, not an independent link.

| FDE start | Length | Raw equal bytes | Equal outside RELA | Fields |
| --- | ---: | ---: | ---: | ---: |
| 0x38d91b0 | 1,288 | 1,216 | 1,212 / 1,212 | 19 |
| 0x43bd910 reserve | 142 | 130 | 130 / 130 | 3 |
| 0x43bd550 grow | 233 | 217 | 217 / 217 | 4 |

One selected envelope, zero raw-equal bodies, one relocation-qualified and
zero unmatched. Of 16 indexed FDEs of that length only this one qualifies.
The two out-of-lane allocation helpers are linkage checks only. The envelope
has four extra DW_CFA_nop padding bytes in the object and a symbolic personality
versus 0x5cad7b0. All active CFI instructions and all seven LSDA rows agree.
The allocator slot addends, memcpy import and resume PLT are checked. The
external payload declaration represents only the call boundary. Its six-byte
wrapper is not compared to the 851-byte callee. Allocator implementations,
the error variants, complete caller and whole-component identity remain open.
No gate change. Next isolate the child dispatch at 0x36c5752.

## Reproduce

From the repository root with Linux x86-64, Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 and cached locked dependencies of the wrapped action harness.
Only tikv-jemallocator 0.6.0 is passed to the probe. [measure.py](measure.py)
gives the exact compiler commands. The source uses a scoped vector inside
Ok to recover the common tag store. Symbol hash suffixes may vary by checkout.
Replay permits only consistent renumbering of these suffixes, with no code
or relocation normalization beyond the fields above.

~~~sh
p=research/work-items/RE-009-node115-abci-action-envelope
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_byte_window_overlaps tests.test_byte_windows_io
python3 tools/byte_window_overlaps.py
make verify catalogue-check
~~~

[Offline output](offline.log) includes two optimization levels of tests with
a synthetic payload boundary. The comparison rejects a nonzero presence check,
little-endian nonce, forward limbs, a different success niche and a slice-based
append. It checks opcode, destination and extent mutations. To regenerate on
the reference tree use `bash "$p/run.sh" --write`, then `bash "$p/register.sh"`
and `make catalogue`. No captured code was executed.
