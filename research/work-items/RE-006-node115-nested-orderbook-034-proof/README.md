# RE-006 #3915 · #115 orderbook slab growth at insert return

Linux x86-64 ELF virtual addresses. Base 0010df541247368a9c7a766b44da5b31c066b551.
Target artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What buffer and capacity accompany the pre-insert index when growth is required?
The dependency-free child at `src/node115-priority-three/insert-return/Cargo.toml`
models a plan. Its parent manifest declares no child dependency. Directory nesting
does not prove production wiring. The child leaves capacity unchanged even when
grew_collection is true. RE-006-node115-shared-insert-return resolved the slots,
RE-006-book-slab-link-115 stubbed growth with doubling and a floor of four,
and RE-006-node115-order-ring-growth describes a different, 32-byte element.
Here the 272-byte slab path is checked through publication and destination reload.

## Observations

* Four direct calls from 0x5911890 and 0x5911b30 reach the two insert bodies
  (sites in offline.log). At 0x58df53b and the corresponding site +0x430,
  r13 receives head, rbp length. The saturating counter store precedes both
  checks. Equality with length then capacity admits the grow call with rdi=r14.
  Calls 0x58df587 and 0x58df9b7 use distinct R_X86_64_RELATIVE slots
  0x64e5a30 and 0x64e5a38 with the same addend 0x43bbd40.
* At 0x43bbd4d the doubled qword wraps. Unsigned compare against five and
  cmovae select that value or four. At 0x43bbd75 the arguments to 0x43bd550
  are stack output, old capacity, old pointer, selected count, 8 and 0x110.
  MUL overflow or product above 2^63 - 8 takes the size exit. Otherwise
  8 < 17 and 8 <= requested bytes force the two short allocation paths.
  Zero old capacity uses `[0x64df480](bytes)`, nonzero uses
  `[0x64df588](old pointer, bytes)`, where brackets denote indirect calls.
* Size rejection writes tag 1 and zero at output+8, leaving +16 unspecified.
  A null result writes tag 1, 8 and requested bytes. Both reach the call via
  0x64df498 without publishing a new buffer or capacity. The preceding counter
  write precludes inferring rollback. Non-null writes tag 0, pointer and bytes.
  0x43bbd85 publishes pointer at header+8 then 0x43bbd89 stores count at +0.
  At 0x58df594 and 0x58df9c4 the caller adds the reloaded pointer to
  old head * 272 before the copy call, then advances length and head.

## Interpretation and limits

The slots act as allocation and reallocation for this layout. For a valid
full header with head 3, the child alone yields length 4 and capacity 3.
The packet adapter projects capacity 6 and destination new_base + 816.
It links the actual child, accepts synthetic allocation results and reports
stops as Rust errors. It does not implement allocation, failure handlers,
journal effects, unwind, raw memory writes or production integration.
The previous stub's formula holds for valid capacities. No general validity
claim for malformed headers, no execution of target code or byte equivalence.
The six FDEs already have prior evidence. No new window or gate requested.
Coordinator candidate is the two insert-to-grow data bindings. Next trace
the failure handler's consumption of the unspecified size-exit word.

## Offline replay

From the repository root with work/ present, run

```sh
d=research/work-items/RE-006-node115-nested-orderbook-034-proof
bash "$d/replay.sh"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

offline.log records tool versions, child hashes, FDE bounds and body hashes,
growth instructions, four rejected in-memory mutations and three Rust tests.
The verifier checks indexed pcrel sdata4 ranges directly in .eh_frame, decodes
with Capstone x86-64 Intel syntax and resolves RIP call displacements to slot
VAs. No byte masks. Only selected allocation paths and append blocks are
checked semantically. Controls run after authentication on private copies.
Tests cover relocation, second append, vacant reuse, occupied rejection,
the last fitting doubled layout, oversize and null. The Rust tests exercise
the projection independently of the static instruction checks.
