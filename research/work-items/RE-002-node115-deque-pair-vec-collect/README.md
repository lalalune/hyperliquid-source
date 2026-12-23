# RE-002 node 115: Vec::from_iter(vec_deque::IntoIter) for the 0x38-byte pair ring, six copies

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Lane: small dependencies (rust-alloc), issue #11390. Component: foundation (the only caller of the
`0x2344d70` copy is `BTreeMap::from_iter` at `0x23af940`).

Status: **six windows matched, relocation-qualified (6,798 bytes).** Each complete `.text` FDE equals the
post-ThinLTO object bytes of a rustc 1.95.0 build of the probe outside its relocation fields. This closes the
1,133-byte `0x2344d70` family that [RE-002-node115-deque-pair-vec-drop](../RE-002-node115-deque-pair-vec-drop/README.md)
left unreproduced. It does not close an identity gate.

## Observations (asserted by verify.py and tools/packet.py --check)

| FDE | Bytes | Outer pair slice drop (+0x329) | Landing-pad Vec drop (+0x3a2) |
| --- | ---: | --- | --- |
| `0x2344d70` | 1,133 | `0x24af750` | `0x23064a0` |
| `0x2347330` | 1,133 | `0x24ae4a0` | `0x2305050` |
| `0x234f6c0` | 1,133 | `0x24b0040` | `0x2306b50` |
| `0x2364270` | 1,133 | `0x24b16a0` | `0x2307630` |
| `0x2365570` | 1,133 | `0x24afd60` | `0x2306880` |
| `0x2368630` | 1,133 | `0x24b11f0` | `0x2307350` |

- All six FDEs have the same instructions apart from call and rip-relative displacements. Each allocates
  `len * 0x38` bytes (`imul rsi, rbx, 0x38`; bound `0x249249249249249`).
- One compiled body (`bodies.bin`, 1,133 bytes) equals all six outside their 120 relocation fields:
  6,354 of 6,798 bytes are raw-equal, 0 bytes differ outside the fields.
- Field outcomes: 78 `equal` (allocator GOT slots resolve to the `_rjem_malloc` and `_rjem_sdallocx` windows;
  `alloc::raw_vec::handle_error`, `core::panicking::panic_in_cleanup` and `_Unwind_Resume` resolve to the
  published 1.95.0 alloc and core rlib bodies or the PLT) and 42 `registered`: per copy six calls to the outer pair
  slice drop and one to the Vec drop, each destination an already registered window
  (`node115-storage-archive-cleanup-24af750`, `node115-rsc-*`, `node115-fde-twin-*`). The probe's own slice drop
  is 308 bytes against 388 in the target, so this packet does not reproduce those 42 destinations; the
  deque-pair-vec-drop packet reproduces `0x24af750` (388 B).
- Controls: 384 one-bit changes and 6 one-byte shifts of the target are rejected.
- Negative results ([offline.log](offline.log)): the same source with 16 codegen units gives 0x274 bytes; with the
  value replaced by the opaque 32-byte `O<4>` it gives 0x3cb bytes and calls an out-of-line
  `<VecDeque as Drop>::drop` instead of the slice drop. The earlier two-crate probe gave 0x358 (1 unit) and 0x274
  (16 units).

## Method

[build.sh](build.sh) instantiates the MIT ring-row probe of
[RE-002-node115-alloc-ring-row-units](../RE-002-node115-alloc-ring-row-units/probe.rs) with key `B<20>` and value
`L1Map<Bytes, (u64, Out)>` ([probe/row.rs](probe/row.rs) holds the `bytes::Bytes` and tagged-result stand-ins of the
deque-pair packet) over the repository `L1Map` (`src/node115-base/src/l1_map.rs`): one crate, ThinLTO,
3 codegen units, `-Copt-level=3 -Coverflow-checks=yes`, as in the RE-001 foundation deque-collect packet. The
probe's allocator externs are renamed to the `_rjem_` entry points; that changes symbol names, not code. The
compiled body comes from source. Relocation fields are filled from the target's own call and GOT destinations,
each of which is then checked against a probe body, a library body or a registered window. Nothing is executed.

## Inferences

- #115 turns a ring of `([u8; 20], L1Map<Bytes, (u64, Out)>)`-shaped pairs into a vector before
  `BTreeMap::from_iter`: the promotion path of a nested `L1Map`. The value's drop must be heavy enough that
  `drop_in_place::<[T]>` stays out of line, so that `<VecDeque<T> as Drop>::drop` inlines into the cleanup.
- The five other copies are the same generic for other 0x38-byte pair types whose slice drops differ.

## Unknowns

- The real key and value types. The probe types are layout witnesses (size, alignment, niche, drop shape).
- Which codegen-unit split of the node gives this instance the neighbours a 3-unit probe gives it.

## Reproduce

    bash research/work-items/RE-002-node115-deque-pair-vec-collect/build.sh OUT
    python3 -B research/work-items/RE-002-node115-deque-pair-vec-collect/tools/packet.py research/work-items/RE-002-node115-deque-pair-vec-collect --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-002-node115-deque-pair-vec-collect/verify.py
