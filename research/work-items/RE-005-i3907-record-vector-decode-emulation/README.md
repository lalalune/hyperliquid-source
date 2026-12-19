# RE-005 #3907: two #115 vector decoders run with their real record elements

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no byte windows registered. The
  bodies already have compared identity windows. This packet adds behaviour vectors only.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses with half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `9ec5f3d02e`.
- Claim status: the rows are observations, produced by interpreting the target instructions. The element
  types are inferred from the element bodies (see
  [RE-005-i3907-record-decoder-emulation](../RE-005-i3907-record-decoder-emulation/README.md)) and the slot size.
- Scope: the issue's behaviour criterion "depth/length/budget overflow, malformed containers and allocation
  failure", for a container whose elements are real record decoders. The earlier
  [container packet](../RE-005-i3907-container-decode-emulation/README.md) ran a generic vector decoder with a
  test-double element.

| Vector | Body (FDE extent) | Element (passed in `rdx`) | Slot | Element charge | Loaded by |
| --- | --- | --- | ---: | ---: | --- |
| `vec_addr_sig` | `0x232be90..0x232c13f` | `0x2455370` (`[u8; 20]`, signature) | 96 | 85 | map decoder `0x2dd25f0`, `lea` at `0x2dd25fd` |
| `vec_addr_u64` | `0x232d520..0x232d743` | `0x29356c0` (`[u8; 20]`, u64) | 32 | 28 | map decoder `0x2dd27c0`, `lea` at `0x2dd27cd` |

The element bodies and their callees `0x2cd7d20`, `0x2cd7ac0`, `0x2cd7830`, `0x2cd7d90`, `0x58225c0` and
`0x5822700` run as target code. Library calls are served by recorded test doubles:

- malloc `0x6355830`, a bump allocator that can be told to refuse;
- sized dealloc `0x635de30`;
- the allocation-error handler `0x141e264`, which never returns;
- the RawVec `grow_one` slots `0x64e4fd8` (-> `0x43bbdb0`) and `0x64e5018` (-> `0x59624d0`);
- the two core panic slots.

`verify.py` checks every GOT binding against `.rela.dyn`, the two `lea` instructions and all 10 FDE extents.

## Reproduce

```sh
python3 -B research/work-items/RE-005-i3907-record-vector-decode-emulation/verify.py          # rows, coverage and target mutants must match
python3 -B research/work-items/RE-005-i3907-record-vector-decode-emulation/rust_mutants.py    # four wrong Rust models must fail
(cd src/bincode-fork && cargo test --offline --test record_vector_decode_emulation_115)
```

Needs Python 3 with capstone (checked with 3.12.3 and capstone 5.0.7) and rustc 1.95.0. [offline.log](offline.log)
holds the output.

## Evidence

Each row records:

- the result: the elements and the capacity, or the exact error;
- the cursor;
- the stored `bytes_read`;
- the allocator calls, in order.

Inputs per vector:

1. Zero to three one-byte elements with 0..2 trailing bytes.
2. Two mixed-width elements, cut at every byte.
3. An `fe` or `ff` marker in the last varint of element 1 of 3, on both paths.
4. Noncanonical (`fb 02 00`, `fc 01 00 00 00`) and invalid (`fe`, `ff`) length prefixes.
5. Lengths of preallocation bound − 1, the bound, bound + 1 and 2^40, each followed by one element.
6. For 1, 2 and 3 elements, limits at 7 and 8, at the real charge and one below it, and at the up-front claim, one below and one above it. Then start offsets at both sides of the claim, for mid-range and `u64::MAX` limits.
7. A length whose slot product overflows, and a length whose add overflows.
8. Truncation inside element 2 of 3 under a limit that admits the whole vector.
9. A refused allocation, for a small length and for a length above the bound.

308 rows are in [vectors.tsv](vectors.tsv) (`vec_addr_sig` 187 + 2 refused, `vec_addr_u64` 117 + 2 refused). [verification.json](verification.json) holds the outcomes, coverage and mutants.

### Observed behaviour

1. **The length is charged, then every slot is claimed up front at the slot size.** The length varint
   charges 8. Then `len * 96` (or `len * 32`) is claimed with an overflow-checked multiply and add, and the sum is
   stored before the compare. Before each element, the slot size is refunded (`0x232bfe4..0x232bffb`, only
   when a limit is set), and the element then charges its own fields: 85 or 28.
   - A complete vector of n elements ends at `8 + 85n` (or `8 + 28n`), not at the claimed `8 + 96n`. One signature row ends at 93.
   - A limit between the real charge and the up-front claim still fails. With one element, limits 92, 93 and 103 give `LimitExceeded`, cursor 1 and `bytes_read` 104. Limit 104 succeeds with `bytes_read` 93.
2. **Overflow.**
   - A length whose slot product overflows (`fd ab aa .. 02`) fails with `LimitExceeded`. Only the length's 8 is stored, and the cursor is after the prefix.
   - An overflowing add leaves `bytes_read` unchanged.
   - Limit `u64::MAX - 1` stores `u64::MAX`, and the row fails.
3. **Preallocation.**
   - The decoder allocates `min(len, 0x2aaa)` 96-byte slots, or `min(len, 0x8000)` 32-byte slots: at most 1,048,512 or 1,048,576 bytes. It does this once, after the budget accepts the length and before the first element.
   - Length 2^40 with one element of input allocates 1,048,512 bytes, decodes that element, then fails with `UnexpectedEnd(20)` at the second element and frees the same size.
   - A zero length allocates nothing.
4. **Element errors pass through unchanged.** The first failing element's error is returned, with the earlier
   elements consumed and the buffer freed (`dealloc(size = cap * slot)`). Truncation inside element 2 of 3 leaves `bytes_read` at the up-front claim minus the refunds plus that element's claims so far.
5. **Allocation failure** calls the handler with align 8 and the requested size (`handle_error(8, 96)`,
   `handle_error(8, 1048512)`), after the length is consumed.

Coverage:

- All instructions of the record and leaf callees are interpreted, except the in-element limit arms of `0x2cd7d20` and `0x2cd7d90`. The up-front claim always fails first, so these rows never reach them; the record packet covers them.
- The vector bodies miss four kinds of code:
  - the `grow_one` call (`0x232c05e..0x232c069`, `0x232d67b..0x232d684`), which needs more than `0x2aaa` (or `0x8000`) decoded elements;
  - the refund-underflow panic (`0x232c0f6..0x232c103`, `0x232d6ff..0x232d70c`), unreachable after the up-front claim;
  - the unwind landing pads;
  - one alignment `nop` each.

### Target mutation controls

Six one-byte edits each change rows:

- the up-front slot charge `0x60` at `0x232bed2`;
- the preallocation bound compare at `0x232bf2f`;
- the per-element refund at `0x232bff7`;
- the element Err-tag compare at `0x232c011`;
- the 32-byte slot shift at `0x232d564`;
- the element Err-tag compare at `0x232d66d`.

## Implementation and comparison

[`src/bincode-fork/tests/record_vector_decode_emulation_115.rs`](../../../src/bincode-fork/tests/record_vector_decode_emulation_115.rs)
decodes `Vec<([u8; 20], BlockSignature)>` and `Vec<([u8; 20], u64)>` with the crate's `decode_elements`. It
compares four things:

- the elements or the exact error;
- the capacity, and the target's malloc size against `capacity * size_of::<T>()`;
- the cursor;
- `bytes_read`.

On error rows, a counting global allocator in the test checks that the largest allocation made by the crate equals the target's malloc size. This covers the 2^40 row's 1,048,512-byte buffer.

Refused rows are checked against the formula `min(len, MAX_PREALLOCATION_SIZE / slot) * slot`, using the crate's constant. The Rust side aborts in `handle_alloc_error` there and is not run.

All 304 runnable rows agree, and so do the 4 refused rows' sizes. No crate source changed.

`rust_mutants.py` applies four wrong models to `src/bincode-fork/src/de.rs`, and all four fail:

| Wrong model | Result |
| --- | --- |
| no up-front slot claim and no refund | fails |
| no per-element refund | fails |
| up-front claim at slot size minus one | fails |
| preallocation bound halved | fails |

## Results and limitations

- **Rows:** 308. Rust agrees on every runnable row: result, capacity, cursor, budget and allocator calls.
- **Mutants:** 6 of 6 target mutants detected, and 4 of 4 Rust mutants.
- **Not covered:**
  - growth past the preallocation bound, which needs more than 10,922 or 32,768 decoded elements in the interpreter;
  - the map decoders `0x2dd25f0` and `0x2dd27c0` above these vectors, which sort the elements and build a map;
  - other element bindings of `0x232be90` and `0x232d520`.
- **Next question:** run the map decoder `0x2dd25f0` on these rows, with the sort and the map insertion as target code or as recorded doubles, and check duplicate-key handling.
