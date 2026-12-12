# RE-001 and RE-002 • RawVec reserve failure dispatch

Foundation utilities #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Integration baseline `0439d99d153370ba4b8f6f0f3f5ceae4d9c57e67`. All addresses are ELF VAs.

What does a failed buffer growth request report, including when the
allocator result is only partly written? Can the same Rust library bodies
explain the failure transfers, source coordinates and hook dispatch?

## Register and memory contract

The [original reserve packet](../RE-001-buffer-grow-963a10-115/README.md)
captured the element width for growth arithmetic but omitted it from the
allocator signature. The [allocator packet](../RE-001-alloc-boundary-63650-115/README.md)
describes the sixth argument. Both original records remain intact.

* `0x5963a17` saves width from R8 to R9. `0x5963a2c` moves alignment from
  RCX to R8. The call at `0x5963a6f` passes the result address, old capacity,
  old pointer, requested element count, alignment and width to `0x5963650`.
  There `0x5963658` loads R9 into RAX, `0x596365b` saves R8 and `0x5963664`
  multiplies RAX by RCX. The 142-byte and 233-byte functions are checked
  against the [reserve](../RE-002-node115-sort-reverse-link/linked-comparison.json)
  and [finish_grow](../RE-002-node115-alloc-vector-link/linked-comparison.json)
  linked Rust archives. They receive no additional byte credit.
* Size multiplication overflow or a product greater than
  `2^63 - alignment` (unsigned wrapping subtraction) skips the allocator.
  The store at `0x5963726` uses offset 8 with value zero. The tag is 1,
  and the final word at +16 retains previous stack contents. A null leaf
  result instead writes alignment at +8 and byte count at +16.
* The dword tag check at `0x5963a74` branches on 1. The two qwords at
  +8 and +16 then enter `0x141e264` via slot `0x64df498`. Its first-word
  test ignores the stale second word on the zero branch. Zero element
  width and a carry in length plus additional go to the same handler at
  `0x5963a21` with EDI cleared. Neither failure path changes the descriptor.
* On success `0x5963a7f` stores the returned pointer, followed by the
  element count at `0x5963a83`. Length is untouched. For example, a
  request growing two 96-byte elements to five with alignment 32 sends
  the aligned reallocator 480 bytes and alignment exponent 5.

The [growth model](../../../tools/buffer_grow_963a10_115.py) supplies five
argument words to the callback, including the width recovered by #8272.
The original reserve verifier still supplies four-argument callbacks.
At `35fe63d38` the first of those checks raises `TypeError` before
the descriptor store. The model now checks the signature before invocation
and omits the last argument only for the old callback form. A callback
that raises never gets retried. The integrated path calls the [allocator model](../../../tools/alloc_boundary_63650_115.py)
with both size dimensions. Only the leaf allocator result is supplied.
[Controls](../../../tests/test_buffer_grow_963a10_115.py) exercise all four
leaf signatures, poison the result area, check both sides of the limit and
vary the upper bits of arguments and results. Exceptions represent transfers
to the two failure branches. No host allocation failure is triggered.

## Rust library placement

[rebuild.py](rebuild.py) authenticates the alloc and std Rust 1.95.0 release
rlibs against the [published hashes](../RE-002-node115-std-census/census.json).
The Rust libraries retain their MIT or Apache-2.0 terms. All source bodies
come from whole x86-64 function sections in those archives. Apply the 14
compiler PC32, PLT32 and GOTPCREL fields using the symbol, callee or slot
VA minus four minus the field VA. All nine CIEs and CFI programs agree,
with no LSDA in these functions.

| Function | VA | Size | Address evidence |
| --- | --- | ---: | --- |
| RawVec handle_error | `0x141e264` | 21 | prior census |
| capacity_overflow | `0x141e280` | 29 | prior census |
| handle_alloc_error | `0x141e251` | 19 | 1 of 223 |
| std allocation error shim | `0x5c827a0` | 19 | 1 of 223 |
| rust_oom | `0x5c9af00` | 26 | prior census |
| short backtrace wrapper | `0x5c78370` | 9 | 1 of 347 |
| rust_oom closure | `0x5c81140` | 44 | prior census |
| process abort | `0x5c9b050` | 9 | 1 of 347 |
| Unix abort | `0x5c9fd70` | 10 | 1 of 92 |

The four previous census starts account for 120 bytes. The other five
addresses come from a finite search across complete same-size .text FDEs.
Each search binds the callee first, then checks raw equality. These 66
bytes are registered separately as Rust dependencies. The identical
19-byte source bodies reproduce the [earlier two wrapper witnesses](../RE-002-node115-thinlto-import-link/README.md).
Each swaps the two arguments, so the out-of-memory hook sees alignment
then byte size. The two short abort functions lead to the ELF import
`abort` at its unique .got address, excluding the PLT entry.

The capacity diagnostic occurs 16 times. The copy closest to the compiler
source path is `0x456d73`. Follow the object's Location pointer and addend
into its pooled strings to recover the full 80-byte path ending in
`alloc/src/raw_vec/mod.rs`. Only one .data.rel.ro entry names it with
line 28, column 5, at `0x63f3cf0`. This resolves the previously
[unqualified panic location](../RE-002-node115-rawvec-error-source/README.md).

The [previous hook observation](../RE-002-node115-std-oom-source/README.md)
is checked by taking the slot immediately preceding the default hook's
unique .got entry, in source order. This placement hypothesis gives
`0x64ec698` pointing to aligned .bss storage at `0x64fffb8`. If the
loaded pointer is zero, the closure selects the default at `0x5c9ad9a`.
A returning hook is followed by process abort. The installed runtime
pointer, hook body, external allocator effects and system abort behavior
remain outside this result.

[Unlinked](unlinked.bin) and [linked](linked.bin) archives agree at
140 and 186 of 186 bytes respectively. The [record](comparison.json)
retains the relocation masks, each original mismatch, source symbols,
trial counts and nine controls. Substituting a different literal, the
wrapper's own slot or a shifted callee binding always passes the old
mask and fails raw equality. None of these results change an acceptance gate.

## Replay

From the repository root with Rust 1.95.0, GNU ar and Python with
Capstone, run the following offline checks. [Output](replay.txt) includes
compiler and archive identities. The captured ELF is only read as data.

```sh
python3 -B research/work-items/RE-001-node115-reserve-growth/rebuild.py work/grow-id/replay
python3 -B research/work-items/RE-001-buffer-grow-963a10-115/verify.py
python3 -B research/work-items/RE-001-alloc-boundary-63650-115/verify.py
python3 -B tests/test_alloc_boundary_63650_115.py
python3 -B -m pytest -q tests/test_buffer_grow_963a10_115.py
```
