# RE-005 #3907: both #115 `GreetingHash` decoders run end to end on variants 0 and 2

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no byte windows registered. This
  packet adds behaviour vectors and corrects the drop order of one Rust model.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses with
  half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `c36ad42fe0`.
- Claim status: the rows are observations, produced by interpreting the target instructions. The role names
  below (vector, signature, record, drop) are inferences from the calls and results. The Rust type is the
  crate's `NormalizedGreetingHash`; variants 0 and 2 do not depend on its map type.
- Scope: variant 0 (`Signatures`) and variant 2 (`Fixed`) of the two `GreetingHash` decoder copies. The
  [maps packet](../RE-005-i3907-greeting-hash-decode-emulation/README.md) covers variant 1, the tag encodings
  and the out-of-range tags. With both packets, all three variants of both copies run as target code.

The maps packet left one question open: does the crate's inline decode of `Signatures` free the two vectors in
the same order as #115 when the last hash fails? It does not. This packet runs both variants from the tag
onwards, answers that question and corrects the model.

| Role | `greet_a` | `greet_b` |
| --- | --- | --- |
| Decoder (FDE extent) | `0x2ce1dc0..0x2ce2a32` | `0x582b520..0x582bce8` |
| u32 tag reader | `0x2cd79c0` | `0x5821150` |
| Vector of 72-byte signatures (called twice) | `0x232cfe0` | `0x58253f0` |
| Signature: two 4-limb groups and a recovery byte | `0x2e3c0f0` | `0x542efe0` |
| Limb group, varint reader | `0x2cd7d90`, `0x2cd7ac0` | `0x5821540`, `0x5821250` |
| Last hash | `0x2941350` -> `0x2cd7ca0` | `0x5434b30` -> `0x5821430` |
| Drop of both vectors (left, then right) | `0x2c9cbb0` | `0x57e26b0`, called at `0x582bc36` |
| `Fixed` body | inline in `0x2ce1dc0` | `0x4e05c10` |
| Record (two usize fields, 2,048 bytes) | `0x2cd9710` (field reader `0x2cd7bb0`) | `0x5968840` (`0x5821340`, bytes `0x58214b0`) |
| Vector growth (GOT `0x64e0070`) | `0x14ca8c0` -> `0x14cab60` | same |

29 functions run as target code: the table above and the varint width readers reached through the GOT
(`0x5822490`, `0x58225c0`, `0x5822700`, `0x5822710`). `verify.py` checks that each one is an FDE start and
records its extent. It also checks every GOT binding against `.rela.dyn`. Library calls are served by recorded
test doubles:

- malloc `0x6355830`, realloc `0x635a7a0`, and sized dealloc `0x635de30`, which checks the size against the
  allocation;
- memcpy (GLOB_DAT `0x64df508`; the memmove and memcmp slots are bound but not reached);
- the two allocation-error handlers `0x141e264` and `0x141e251`, which never return;
- the core panic entries.

## Reproduce

```sh
p=research/work-items/RE-005-i3907-greeting-hash-variants-emulation
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py          # rows, coverage and 7 target mutants must match (about 8 minutes)
python3 -B $p/rust_mutants.py    # 6 wrong Rust models must fail
(cd src/bincode-fork && cargo test --offline --test greeting_hash_variants_emulation_115)
```

This needs Python 3 with capstone and rustc 1.95.0. It was checked with Python 3.12.3 and capstone 5.0.7.
[offline.log](offline.log) holds the output.

## Evidence

[vectors.tsv](vectors.tsv) has 1,102 rows: 551 inputs, each run through both copies. Each row records:

- the result. For variant 0: both hashes, and each vector's capacity, length and the input signatures it
  holds, in order. For variant 2: which input record each of the three boxed records is, and their fields;
- the sizes of the allocations still live;
- or the error, the cursor, the stored `bytes_read`;
- every allocator call, in order.

Every input signature and record has distinct bytes, so each element is matched to exactly one input. The
growth input is the exception: it holds 14,564 zero signatures, reported as `u*14564`.

The 551 inputs:

1. Variant 0, well-formed: vector lengths (0,0), (1,0), (0,1), (2,3), (5,1), (17,9), and 14,564 signatures
   (one past the 1 MiB preallocation). The limbs of each signature use every varint width (1, 3, 5 and 9 bytes).
2. Variant 0 declared lengths 14,563, 14,564, 2^32, 2^61 - 1, 2^61, `u64::MAX / 72 + 1` and `u64::MAX`,
   followed by one signature and nothing else, without a limit and with limit 2^40 (14 inputs).
3. Variant 0 with the markers `fe` and `ff` in a limb of the left vector, and `fe` in the right vector.
4. Tag encodings `fb 00 00` (variant 0) and `fc 02 00 00 00` (variant 2).
5. Variant 0 cut at every byte of a 160-byte input (160), and every limit from 0 to 280 on it; it needs 279.
6. Variant 2, well-formed: fields 0/1, 0xfa/0xfb and 0x12345678/`u64::MAX`, and a second input with fields
   `u64::MAX`/`u64::MAX`, 0/0 and 2^32/0xffff.
7. Variant 2 cut at 25 points: inside and at the edges of each field and each byte array of each record.
8. Variant 2 with the markers `fe` and `ff` in each record's fields (6 inputs).
9. Variant 2 limits: 0 to 29, and the values at, one below and one above each claim of each record (51).
10. 4 refused allocations: the left vector buffer, the right vector buffer, the growth realloc, and the box.

### Observed behaviour

1. **The two copies agree on all 551 inputs.** Results, errors, cursors, budgets and allocator calls are all
   equal. `verify.py` fails if any row differs. `greet_a` inlines the `Fixed` body that `greet_b` calls as
   `0x4e05c10`; the behaviour is the same.
2. **Result layout.** Variant 0 is stored with tag `0x8000000000000001` at +0, the left vector at +8, the right
   at +0x20, the first hash at +0x38 and the last hash at +0x58. Variant 2 has tag `0x8000000000000003` and
   the box pointer at +8. Errors have tag `0x8000000000000004`.
3. **Variant 0 budget order** (160-byte input, limit steps at 4, 36, 44, 188, 254 and 279):
   - the tag claims 4, the first hash 32 and the left length 8;
   - each vector claims `72 * n` before it allocates (`44 + 144 = 188`);
   - each signature then returns 72 and claims 32, 32 and 1 (two limb groups and the recovery byte), so it
     costs 65;
   - an over-limit claim still stores the updated counter (limit 188 stops with `bytes_read` 254);
   - if `72 * n` overflows, or the sum overflows, the claim fails with `LimitExceeded` and does not store the
     counter (2^61 - 1 and larger with limit 2^40: `bytes_read` stays 44, cursor 42, no allocation).
4. **Preallocation.** A vector allocates `min(n, 14563) * 72` bytes (`0x38e3` at `0x582547b` and
   `0x232d06e`). The 14,564-signature input grows once, `realloc(1048536 -> 2097072)`, and ends with
   capacity 29,126. Without a limit, a declared length of 2^61 still allocates 1,048,536 bytes before the
   input runs out.
5. **Drop order (the correction).**
   - If the right vector fails, the left vector is freed (`0x582ba88..0x582bab1`).
   - If the last hash fails, both vectors are freed, **left before right**. `greet_b` builds the first hash
     and both vectors as one value at `0x30(%rsp)` (left at +0, right at +0x18, first hash at +0x30) and drops
     it with `0x57e26b0` at `0x582bc36`; `0x57e26b0` frees +0 and then +0x18. `greet_a` does the same with
     `0x2c9cbb0`.
6. **Variant 2.**
   - Each record claims 8, 8 and 2,048 (2,064 per record); the box needs no budget.
   - The three records are read into stack buffers and only then is one 0x1830-byte (6,192) box allocated
     and filled. Errors before that allocate nothing.
   - The record fields use the usize diagnostic: `fe` gives `InvalidIntegerType(5, 4)` and `ff` gives
     `InvalidIntegerType(5, 12)`. The signature limbs use the u64 diagnostic (`2, 4` and `2, 12`). The marker
     byte is not consumed.
   - A short 2,048-byte array gives `UnexpectedEnd(missing)` and consumes nothing.
7. **Allocation failure.** Vector buffers and the growth realloc reach `0x141e264` with `(8, size)`. The box
   reaches `0x141e251` with `(8, 6192)`.

Coverage: 2,655 of 3,136 instructions in the 29 functions are interpreted. Per-function counts are in
[verification.json](verification.json). Not reached: variant 1 inside the two decoders (the maps packet runs
it), the aligned allocation paths of `0x14cab60`, other branches of the varint width readers (for example
`0x5822490` runs 22 of 88 instructions), unwind landing pads and panic arms.

### Target mutation controls

Seven one-byte edits each change rows:

| Edit | Rows changed |
| --- | ---: |
| `0x582547d` greet_b vector `0x58253f0`: preallocated capacity cap `0x38e3 -> 0x38e4` | 12 |
| `0x232d06f` greet_a vector `0x232cfe0`: preallocated capacity cap `0x38e3 -> 0x38e4` | 12 |
| `0x57e26ba` greet_b drop `0x57e26b0`: `je -> jmp`, the left vector is never freed | 57 |
| `0x2c9cbba` greet_a drop `0x2c9cbb0`: `je -> jmp`, the left vector is never freed | 57 |
| `0x4e05d94` greet_b `Fixed` box size `0x1830 -> 0x1838` | 6 |
| `0x582bc03` greet_b: the last-hash result test `cmpb $1 -> $0` | 67 |
| `0x2ce1e3b` greet_a: tag compare `2 -> 3` | 78 |

A first attempt at the capacity mutant edited the bound of the compare at `0x5825474`. It changed no row:
with `cmovb`, a bound of 0x38e4 gives the same capacity for every length. It was replaced by the edit of the
capacity constant at `0x582547b`.

## Implementation and comparison

[`src/bincode-fork/tests/greeting_hash_variants_emulation_115.rs`](../../../src/bincode-fork/tests/greeting_hash_variants_emulation_115.rs)
first checks that the `greet_a` and `greet_b` rows are equal. It then decodes each input with
`NormalizedGreetingHash::decode` under a recording global allocator and compares:

- the result: both hashes, both vectors (capacity, length and the signatures in order), or the three records
  and their fields. Signatures and records are identified by regenerating each input from its index, not by
  decoding the input again with the crate;
- the live allocation sizes;
- the error text, the cursor and `bytes_read`;
- the complete ordered allocator call list.

For refused rows the test checks two things. The crate must make the same calls up to the refused request, and
the handler must get that request's size with align 8 (`handle_error` for vector buffers, `handle_alloc_error`
for the box).

**Correction.** The earlier model in `src/bincode-fork/src/abci.rs` decoded the four `Signatures` fields inline
in the struct expression. When the last hash failed, Rust freed the right vector before the left. It differed
from #115 on 57 of the 551 inputs (32 truncations and 25 limits), all in allocator call order; every result,
error, cursor and budget already matched. The variant now decodes `(first, left, right)` as one tuple, as
`0x582b520` and `0x2ce1dc0` do, and keeps it whole until the last hash has been read. A failure then drops the
tuple in field order, left before right. The 57 rows are the same 57 that the target mutants of the two drops
change. No other crate test changed result (`cargo test --offline` in `src/bincode-fork`: all 55 test targets
pass).

`rust_mutants.py` applies six wrong models to `abci.rs` and `de.rs`. All six fail:

- the earlier inline struct expression;
- the tuple split into locals before the last hash (locals drop in reverse);
- the third record not read;
- record fields read with the u64 diagnostic;
- signature limbs claimed as one group of eight;
- a vector preallocation one element larger.

## Results and limitations

- **Rows:** 1,102 (551 per copy; 547 runnable and 4 refused). The copies agree on all 551. Rust agrees on every
  row: result, error, cursor, budget and allocator calls.
- **Mutants:** 7 of 7 target mutants and 6 of 6 Rust mutants are detected.
- **Model correction:** the `Signatures` drop order in `GreetingHashWith::decode`, grounded in the drops
  `0x57e26b0` / `0x2c9cbb0` and the value built at `0x30(%rsp)` in `0x582b520`.
- **Not covered:**
  - the unreached branches of the varint width readers listed under coverage;
  - a growth realloc that moves data across more than one doubling;
  - the encoders of these variants (`0x2a01300` and the transport greeting writers).
- **Next question:** the encoder side. The issue lists the greeting size and write encoders `0x2cd6de0`
  (1,305 B) and `0x5820410` (1,286 B), with callees `0x2a01300` and `0x5b3e0b0`, as unmatched. Interpret them
  on the values decoded here and compare bytes and budget with the crate's `Encode` impls.
