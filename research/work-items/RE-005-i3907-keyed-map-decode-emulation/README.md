# RE-005 #3907: the two #115 keyed-map decoders run end to end from wire bytes

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no byte windows registered. The
  map bodies already have compared identity windows
  ([wide maps](../RE-005-node115-serialization-wide-maps/README.md),
  [heartbeat bindings](../RE-005-node115-serialization-heartbeat-bindings/README.md)). This packet adds
  behaviour vectors only.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses with half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `2aea4c2465`.
- Claim status: the rows are observations, produced by interpreting the target instructions. The Rust types
  (`SignatureMap`, `ValidatorMap`) are the crate's existing models; the packet tests them and does not change them.
- Scope: the issue's behaviour criterion for containers and allocation failure, for the map decoders above
  the vectors of [RE-005-i3907-record-vector-decode-emulation](../RE-005-i3907-record-vector-decode-emulation/README.md).
  [RE-012-node115-gossip-map-quorum](../RE-012-node115-gossip-map-quorum/README.md) already ran the
  0x2dd25f0 sort and compaction from rows supplied at the vector boundary, for the node-runtime quorum. This
  packet starts from wire bytes, adds 0x2dd27c0, walks the built ring or tree, and records every allocator call.

| Map | Body (FDE extent) | Vector, element | Row | Short sort | Long sort (GOT) | Dedup | Ring shrink | Tree collector | Bulk push |
| --- | --- | --- | ---: | --- | --- | --- | --- | --- | --- |
| `sig_map` | `0x2dd25f0..0x2dd27b5` | `0x232be90`, `0x2455370` | 96 | `0x26c75f0` | `0x64e8668` -> `0x4f3b530` | `0x2318520` | `0x24d0960` | `0x23b6cc0` | `0x1ce3230` |
| `u64_map` | `0x2dd27c0..0x2dd297d` | `0x232d520`, `0x29356c0` | 32 | `0x26c6ef0` | `0x64e8670` -> `0x4f383e0` | `0x2318720` | `0x24ce380` | `0x239f350` | `0x1cf3e00` |

44 functions run as target code: the two maps and every function above, the long sorts' merge, partition and
small-sort helpers (`0x4f52f10`, `0x4ebeca0`, `0x4e62f90`, `0x53fe830`; `0x4fa00e0`, `0x4e7dce0`, `0x4e62730`,
`0x53f6c70`), the collectors' in-place collect and own long sorts (`0x22c8f60`, `0x36f7cd0` and helpers;
`0x22c1710`, `0x4f45180` and helpers), and the six shared readers. `verify.py` checks that each is an FDE start
and records its extent. Library calls are served by recorded test doubles:

- malloc `0x6355830` (bump allocator that can refuse one request), realloc `0x635a7a0`, sized dealloc `0x635de30`
  (the double checks the size against the allocation);
- memcpy, memmove and memcmp, the three `GLOB_DAT` imports at `0x64df508`, `0x64df568`, `0x64dfb50`;
- the allocation-error handlers `0x141e264` (RawVec buffers) and `0x141e251` (tree nodes), which never return;
- the core panic entries.

`verify.py` checks every GOT binding against `.rela.dyn`. It also checks the node layout immediates in both
bulk pushes:

- leaf sizes: `mov edi,0x400` at `0x1ce37d6` and `mov edi,0x140` at `0x1cf41b9`;
- internal node sizes: `0x460` at `0x1ce3788` and `0x1a0` at `0x1cf4169`;
- the u16 `len` at `+0x3fe` and `+0x13e`;
- the first edge at `+0x400` and `+0x140`.

The walk also uses the parent pointer at `+0` and values at `+8`, then the keys at `+0x320` or `+0x60` and the
parent index at `+0x3fc` or `+0x13c`. These offsets are inferred from the built trees and checked on every node
of every tree row: parent links, parent indices, 1..11 keys per node, allocation sizes.

## Reproduce

```sh
p=research/work-items/RE-005-i3907-keyed-map-decode-emulation
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py          # rows, coverage and 6 target mutants must match (about 25 s)
python3 -B $p/rust_mutants.py    # 9 wrong Rust models must fail
(cd src/bincode-fork && cargo test --offline --test keyed_map_decode_emulation_115)
```

Needs Python 3 with capstone (checked with 3.12.3 and capstone 5.0.7) and rustc 1.95.0. [offline.log](offline.log)
holds the output.

## Evidence

Each row of [vectors.tsv](vectors.tsv) records:

- the result: the ring (capacity, head, length) or the tree (height, length, leaf and internal node counts);
- the sizes of the allocations still live;
- which input rows survive, in iteration order. Every input row carries a distinct value, so each container entry
  is matched to exactly one input row by its key and value bytes;
- the error, the cursor, the stored `bytes_read`;
- every allocator call, in order.

Inputs per map, 160 rows in all (`sig_map` 76 + 4 refused, `u64_map` 76 + 4 refused):

1. Distinct keys, ascending and descending, at 0, 1, 2, 3, 19, 20, 21, 22, 40, 63, 64, 65, 66, 100, 130 and 160
   rows. This crosses the short/long sort boundary (20/21), the ring/tree boundary (64/65) and tree height 2.
2. 30 inputs with repeated keys from pools of 1 to 100 keys, 2 to 140 rows, shuffled. Some dedup to exactly 64
   or 65 distinct keys.
3. Runs of three equal keys, descending pairs, and two alternating keys.
4. Keys that differ only at byte 0, 15 or 16. The dedup compares bytes 0..16 and 16..20 with separate loads.
5. Truncation in the first and in the last row; a limit one below and at the up-front claim.
6. Refused allocations: the vector buffer, the ring's shrink `realloc`, the first long-sort buffer, and the first
   tree leaf.

### Observed behaviour

1. **Sorting.**
   - The rows are stably sorted by the 20-byte key (`memcmp` length 20).
   - Lengths 2..20 use the insertion sort and allocate nothing.
   - From 21 rows the long sort allocates a scratch buffer of `max(48, n) * row` bytes (4,608 bytes for 21 to 48
     96-byte rows), except where it fits the 4,096-byte stack buffer (32-byte rows up to 128).
2. **Last occurrence wins.**
   - Equal keys are removed in place.
   - The survivor is the row that came last in the input, stored at the first occurrence's sorted position
     (the swap at `0x2318582` / `0x231878e`).
   - Every repeated-key row shows this, in both maps and on both sides of every boundary.
3. **Ring or tree after dedup.**
   - **Ring: 64 rows or fewer after dedup** (`cmp rdx,0x40; jbe` at `0x2dd266e` / `0x2dd283e`).
     - The vector becomes a ring with head 0. Its buffer is shrunk with `realloc(cap*row -> len*row)` only when
       rows were removed.
   - **Tree: 65 rows or more.**
     - The collector reuses the vector buffer in place and sorts again. That sort allocates its own scratch
       for more than 20 rows, unless the buffer fits the stack.
     - It then bulk-pushes leaves of 0x400 or 0x140 bytes and internal nodes of 0x460 or 0x1a0 bytes.
     - It frees the vector buffer at its original capacity last. 65 rows give 6 leaves under one internal node;
       160 rows give height 2 with 14 leaves and 3 internal nodes.
4. **Decode errors pass through before any sorting.** The vector's error, cursor and budget are returned
   unchanged, and its buffer is freed.
5. **Allocation failure.**
   - Vector buffer, ring shrink and sort scratch reach `0x141e264` with `(8, size)`.
   - A tree leaf reaches `0x141e251` with `(8, 0x400)` or `(8, 0x140)`.

Coverage: 5,109 of 8,812 instructions in the 44 functions are interpreted (per-function counts are in
[verification.json](verification.json)). The parts not reached are:

- the quicksort and partition paths of the collectors' long sorts (`0x42467b0`, `0x435a190`, `0x43798c0`,
  `0x4e9a0e0`). The collector input is already sorted, so its sort finds one run;
- `finish_grow` (`0x231dc90`, `0x231e050`), which the in-place collect never needs;
- the shared reader `0x5822700`, which none of these values reach;
- unwind landing pads and panic arms.

### Target mutation controls

Six one-byte edits each change rows:

| Edit | Rows changed |
| --- | ---: |
| `0x2dd2671` ring/tree split `0x40 -> 0x3f` | 6 |
| `0x231856e` sig dedup equality mask `0xffff -> 0xfffe` | 44 |
| `0x26c76aa` sig insertion sort `memcmp` length `20 -> 19` | 8 |
| `0x2dd2841` u64 ring/tree split `0x40 -> 0x41` | 6 |
| `0x231877b` u64 dedup equality mask `0xffff -> 0xfffe` | 38 |
| `0x26c6f7c` u64 insertion sort `memcmp` length `20 -> 19` | 8 |

## Implementation and comparison

[`src/bincode-fork/tests/keyed_map_decode_emulation_115.rs`](../../../src/bincode-fork/tests/keyed_map_decode_emulation_115.rs)
decodes each row with the crate's `SignatureMap::decode` and `ValidatorMap::decode`. A recording global allocator
logs every `alloc`, `realloc` and `dealloc` during the decode, in the target's notation. The test compares:

- the container kind and length;
- the ring capacity and head;
- the tree's leaf and internal node counts, from the live allocation sizes;
- the surviving input rows in iteration order;
- the error, the cursor and `bytes_read`;
- the complete ordered allocator call list.

For refused rows the Rust side cannot run the abort. It checks two things instead:

- the crate makes the same calls up to and including the refused request;
- the handler gets that request's size with align 8.

All 152 runnable rows agree, and so do the 8 refused rows. The tree height is a target-only field: the crate's
`BTreeMap` does not expose it. No crate source changed.

`rust_mutants.py` applies nine wrong models to `src/bincode-fork/src/abci/normalized.rs` and
`src/bincode-fork/src/de/heartbeat/rows.rs`. All nine fail:

| Wrong model | Fails on |
| --- | --- |
| first of equal keys kept (both maps) | survivors |
| tree from 64 rows (signature map) | container |
| tree from 66 rows (validator map) | container |
| `sort_unstable_by` (both maps) | allocator calls only: the survivors still matched on these inputs |
| ring not shrunk (both maps) | capacity |
| tree built by repeated `insert` (signature map) | node counts |

## Results and limitations

- **Rows:** 160 (152 runnable, 8 refused). Rust agrees on every row: container, survivors, cursor, budget and
  allocator calls.
- **Mutants:** 6 of 6 target mutants and 9 of 9 Rust mutants are detected.
- **Not covered:**
  - The collectors' quicksort paths. They need an unsorted input, which these decoders never hand to the
    collector.
  - Trees of height 3 or more.
  - The other map decoders with the same shape: `0x4de6040`, `0x4de6470` and `0x2dafd30`.
  - The tree height on the Rust side.
- **Next question:** run `0x4de6040` (`L1Map<User, ValidatorState>`; the issue lists it unmatched because of a GOT
  call to `driftsort_main`) on the same inputs. Its 96-byte rows and dedup are likely to match this packet's
  `sig_map`, so the rows would test whether only the sort call differs.
