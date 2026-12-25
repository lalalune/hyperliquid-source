# RE-009 node 115: two alloc from_iter_in_place instances (storage-p01 part list, issue 3910)

Target: Linux x86-64 artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result (see offline.log)

| Address | Bytes | Instance | Raw equal | Relocations bound |
| --- | ---: | --- | ---: | ---: |
| 0x3d5ca30 | 461 | Vec<((A, R), X)> -> Vec<([u8; 20], R)>, R an 8-byte integer or pointer | 441 | 5/5 |
| 0x3d5d140 | 477 | Vec<((A, f64), X)> -> Vec<([u8; 20], f64)> | 457 | 5/5 |

Both are equal to node 115 outside their relocation fields (GOT loads of _rjem_realloc, _rjem_sdallocx,
handle_alloc_error and the _Unwind_Resume PLT stub). rebuilt.bin holds the bodies as compiled; no field was filled
from the target. Registered as component foundation, dependency rust-alloc (upstream generic, not first-party credit).

## Observations and inferences

- Observed: T is 48 B, U is its first 32 B; U is copied as 16 B + dword (a 20-byte value) and a qword at 0x18.
  The single caller 0x422d5b6 (owner table: foundation) tests the qword at +0x18 for zero.
- Inferred: the first field is a 20-byte align-1 value (address shaped) wrapped in a newtype A in T and unwrapped
  in U; a whole-tuple move (control real-ref-without-wrapper) gives a 404 B memcpy body instead.
- Unknown: the real type of R in 0x3d5ca30. u64, NonZeroU64, *const u64, Option<&u64>, usize and &u64 compile to the
  same bytes; the zero test in the caller suggests a non-null type. X (16 B tail) is not constrained beyond size.

## Build devices (not claims about the node)

The s_* modules are company code. Without them both instances are inlined into their callers (control
no-company-modules); with company modules whose bodies differ, 0x3d5ca30 gets a umax(len,1) trip-count prologue.

## Replay

    p=research/work-items/RE-009-node115-address-in-place-collect
    python3 $p/match.py --verify
    python3 $p/match.py --object $($p/build.sh OUT)
    python3 $p/controls.py SCRATCH

Static analysis only. No gate changes. MIT.
