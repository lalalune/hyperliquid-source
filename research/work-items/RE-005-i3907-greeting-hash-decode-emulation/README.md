# RE-005 #3907: both #115 `GreetingHash` decoders run end to end on the maps variant

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no byte windows registered. This
  packet adds behaviour vectors and corrects the drop order of one Rust model.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses with
  half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `5de5e7f0fb`.
- Claim status: the rows are observations, produced by interpreting the target instructions. The role names
  below (tag reader, first map, drop) are inferences from the calls and results. The Rust type is the crate's
  `NormalizedGreetingHash` (`GreetingHashWith<SignatureMap>`).
- Scope: variant 1 (`Maps`) of the two `GreetingHash` decoder copies, the variant tag (minimal, non-minimal and
  invalid encodings, out-of-range values), truncation, every budget limit of one input, and refused allocations.
  Not included: variants 0 (`Signatures`) and 2 (`Fixed`). The tag-3 mutant only shows that variant 2 starts
  at 0x2cd9710 / 0x4e05c10.

The issue lists `0x4de6040` as unmatched, and the [keyed-map packet](../RE-005-i3907-keyed-map-decode-emulation/README.md)
named it as the next question. Its only caller is `0x5ad0aa0`, which `0x582b520` calls for variant 1
([paired maps](../RE-005-node115-serialization-paired-maps/README.md)). The other copy, `0x2ce1dc0`, reaches
`0x2dd25f0` the same way. This packet runs both copies from the variant tag onwards.

| Role | `greet_a` | `greet_b` |
| --- | --- | --- |
| Decoder (FDE extent) | `0x2ce1dc0..0x2ce2a32` | `0x582b520..0x582bce8` |
| u32 tag reader | `0x2cd79c0` | `0x5821150` |
| Hash + both maps | `0x27392f0` | `0x5ad0aa0` |
| 32-byte hash reader | `0x2cd7ca0` | `0x5821430` |
| First map: vector, row | `0x232c5f0`, `0x24e80f0` | `0x5825bb0`, `0x542bfd0` |
| First map: from rows | `0x2dafd30` | `0x4dc0330` |
| Second map: decoder, vector, row | `0x2dd25f0`, `0x232be90`, `0x2455370` | `0x4de6040`, `0x5826110`, `0x542bfd0` |
| Short sort, dedup, ring shrink | `0x26c75f0`, `0x2318520`, `0x24d0960` | `0x53e6aa0`, `0x5b2d7c0`, `0x5801ca0` |
| Tree collectors | `0x23abf60`, `0x23b6cc0` | `0x5166d60`, `0x51599d0` |
| Long sorts (GOT) | `0x64e8640` -> `0x4f3b0f0`, `0x64e8668` -> `0x4f3b530` | same slots |
| Drops reached | `0x2478910`, `0x2448aa0`, `0x2cabdf0` | `0x51dda90`, `0x57e5b20` |

60 functions run as target code: the table above, the readers they share (`0x2cd7830`, `0x2cd7ac0`, `0x2cd7d20`,
`0x2cd7d90`, `0x581fec0`, `0x5821250`, `0x5821540`, `0x5822490`, `0x58225c0`, `0x5822700`), the in-place collects
and bulk pushes (`0x22c8f60`, `0x1ce3230`, `0x5ad68f0`, `0x4cc7770`), and the long-sort helpers (`0x4f50b70`,
`0x4f52f10`, `0x4ebeca0`, `0x4e62f90`, `0x53fe830`, `0x3ea83e0`, `0x4e9ad30`, `0x36f7cd0`, `0x36fb2d0`, `0x3e026b0`).
`verify.py` checks that each one is an FDE start and records its extent. It also checks every GOT binding against
`.rela.dyn`. Library calls are served by recorded test doubles:

- malloc `0x6355830`, realloc `0x635a7a0`, and sized dealloc `0x635de30`, which checks the size against the
  allocation;
- memcpy, memmove and memcmp (GLOB_DAT `0x64df508`, `0x64df568`, `0x64dfb50`);
- the two allocation-error handlers `0x141e264` and `0x141e251`, which never return;
- the core panic entries.

## Reproduce

```sh
p=research/work-items/RE-005-i3907-greeting-hash-decode-emulation
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py          # rows, coverage and 7 target mutants must match (about 30 s)
python3 -B $p/rust_mutants.py    # 7 wrong Rust models must fail
(cd src/bincode-fork && cargo test --offline --test greeting_hash_decode_emulation_115)
```

This needs Python 3 with capstone and rustc 1.95.0. It was checked with Python 3.12.3 and capstone 5.0.7.
[offline.log](offline.log) holds the output.

## Evidence

[vectors.tsv](vectors.tsv) has 1,194 rows: 597 inputs, each run through both copies. Each row records:

- the result: both hashes, then each map as a ring (capacity, head, length) or a tree (height, length, leaf
  and internal node counts);
- the sizes of the allocations still live;
- which input rows survive, in iteration order. Rows are numbered across both maps and each carries a distinct
  value, so each container entry is matched to exactly one input row;
- or the error, the cursor, the stored `bytes_read`;
- every allocator call, in order.

The 597 inputs:

1. 11 well-formed inputs. Both maps cross the sort threshold (20/21) and the ring/tree threshold (64/65), with
   repeated keys. They include a tree of height 2 (160 rows).
2. 9 tag encodings: non-minimal encodings of 1 (`fb 01 00`, `fc 01 00 00 00`), the values 3, 250, 65535 and
   0xffffffff, and the markers `fd`, `fe` and `ff`.
3. 227 truncations:
   - every prefix of a 212-byte input whose maps are both rings;
   - five cuts each in three inputs, at the second map's count, inside its first row, inside the last hash,
     and one byte short. In these inputs the first map is a tree, both maps are trees, or the second map is
     a tree.
4. 345 limits: every limit from 0 to 344 on a 154-byte input that needs exactly 339.
5. 5 refused allocations:
   - the first vector buffer;
   - the second vector buffer;
   - the second map's ring shrink;
   - the first leaf of the first map's tree;
   - the first leaf of the second map's tree.

### Observed behaviour

1. **The two copies agree on all 597 inputs.** Results, survivors, errors, cursors, budgets and allocator calls
   are all equal. `verify.py` fails if any row differs.
2. **Tag.**
   - `fb 01 00` and `fc 01 00 00 00` are accepted as variant 1, so the tag reader does not reject non-minimal
     varints.
   - 3, 250, 65535 and 0xffffffff give `UnexpectedVariant` with the type name `GreetingHash` (12 bytes at
     `0x936686` / `0x60f7b7`) and the allowed variants at `0x456bb0`. That record is 16 bytes: a null slice
     pointer (the niche of `Range`), then min 0 and max 2.
   - `fd`, `fe` and `ff` give `InvalidIntegerType(U32, U64 / U128 / Reserved)` and leave the cursor at 0.
3. **Budget order** for the 154-byte input:
   - the tag claims 4, the first hash 32 and the map length 8 (limits 4, 36 and 44);
   - the first map claims `2 * 96` before it allocates (236);
   - the rows and the second map follow (318);
   - the last hash completes at 339.
   An over-limit claim still stores the updated counter. For example, limit 60 stops with `bytes_read` 236.
4. **Maps.** Each map sorts stably, keeps the last of equal keys, and keeps 64 rows or fewer as a ring (shrunk
   only when rows were removed), as in the keyed-map packet. In `greet_b` this now includes `0x4de6040`, which
   behaves exactly like `0x2dd25f0`.
5. **Drop order (the correction).**
   - If the second map fails, the finished first map is freed.
   - If the last hash fails, both maps are freed, **first map before second**. In `greet_b` the drop is
     `0x57e5b20`, called at `0x582b765`; in `greet_a` it is `0x2cabdf0`, called at `0x2ce20b6`.
   - `0x5ad0aa0` and `0x27392f0` return the first hash and both maps as one 96-byte value: the first map at
     +0, the second at +0x20 and the hash at +0x40. Dropping that value frees its fields in order.
6. **Allocation failure.** Vector buffers and the ring shrink reach `0x141e264` with `(8, size)`. Tree leaves
   reach `0x141e251` with `(8, 0x400)`.

Coverage: 7,013 of 10,594 instructions in the 60 functions are interpreted. Per-function counts are in
[verification.json](verification.json). These parts are not reached:

- variants 0 and 2 of the two decoders;
- the in-place collects' growth paths and the collectors' quicksort paths, because the collector input is
  already sorted;
- the shared readers' other widths;
- unwind landing pads and panic arms.

### Target mutation controls

Seven one-byte edits each change rows:

| Edit | Rows changed |
| --- | ---: |
| `0x2dafd71` greet_a first map ring/tree split `0x40 -> 0x3f` | 2 |
| `0x4dc0371` greet_b first map ring/tree split `0x40 -> 0x3f` | 2 |
| `0x4de60c1` greet_b second map (`0x4de6040`) ring/tree split `0x40 -> 0x41` | 2 |
| `0x5b2d80e` greet_b dedup equality mask `0xffff -> 0xfffe` | 96 |
| `0x53e6b5a` greet_b insertion sort `memcmp` length `20 -> 19` | 101 |
| `0x2ce1e3b` greet_a tag compare `2 -> 3` | 1 |
| `0x582b562` greet_b tag compare `1 -> 0` | 585 |

## Implementation and comparison

[`src/bincode-fork/tests/greeting_hash_decode_emulation_115.rs`](../../../src/bincode-fork/tests/greeting_hash_decode_emulation_115.rs)
first checks that the `greet_a` and `greet_b` rows are equal. It then decodes each input with
`NormalizedGreetingHash::decode` under a recording global allocator and compares:

- the result: both hashes, both containers (kind, capacity, length) and the survivors in order;
- the tree node counts, from the frees made when the test drops each map;
- the live allocation sizes;
- the error text (including the `UnexpectedVariant` type name and range), the cursor and `bytes_read`;
- the complete ordered allocator call list.

For refused rows the test checks two things. The crate must make the same calls up to the refused request, and
the handler must get that request's size with align 8. The tree height is a target-only field.

**Correction.** The earlier model in `src/bincode-fork/src/abci.rs` decoded the four `Maps` fields inline in the
struct expression. When the last hash failed, Rust freed the second map before the first. It differed from #115
on 25 of the 597 inputs, all in allocator call order. The variant now decodes `(first, left, right)` as one tuple,
as `0x5ad0aa0` / `0x27392f0` do. It keeps that tuple whole until the last hash has been read. A failure then
drops the tuple in field order, first map before second. No other crate test changed result (`cargo test
--offline` in `src/bincode-fork`: all pass).

`rust_mutants.py` applies seven wrong models to `abci.rs` and `abci/normalized.rs`. All seven fail:

- the earlier inline struct expression;
- the tuple split into locals before the last hash (locals drop in reverse);
- the last hash not read;
- allowed variants `0..=3`;
- first of equal keys kept;
- a tree from 64 rows;
- the ring not shrunk.

## Results and limitations

- **Rows:** 1,194 (597 per copy; 592 runnable and 5 refused). The copies agree on all 597. Rust agrees on every
  row: result, survivors, error, cursor, budget and allocator calls.
- **Mutants:** 7 of 7 target mutants and 7 of 7 Rust mutants are detected.
- **Model correction:** the `Maps` drop order in `GreetingHashWith::decode`, grounded in the drops `0x57e5b20` / `0x2cabdf0` and the
  96-byte value returned by `0x5ad0aa0` and `0x27392f0`.
- **Not covered:**
  - variants 0 and 2;
  - trees of height 3;
  - the collectors' quicksort paths;
  - the drop order of variant 0's two vectors when its last hash fails (`0x57e26b0`, from `0x582bc36`). The
    crate still decodes that variant inline.
- **Next question:** run variant 0 (`0x58253f0` twice, then `0x5434b30`) through the same harness and check
  `0x57e26b0`'s drop order against the inline decode of `Signatures`.
