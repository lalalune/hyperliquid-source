# RE-005 #3907: both #115 `AbciStreamGreeting` encoders run end to end on values the #115 decoders built

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no byte windows registered. This
  packet adds behaviour vectors for the encode side of the greeting codec; no Rust model changed.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses with
  half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `c5f328a21f`.
- Claim status: the rows are observations, produced by interpreting the target instructions. Role names
  (size pass, writer, growth, signature, map, record) are inferences from the calls and results. The Rust
  type is the crate's `AbciStreamGreeting` (`src/bincode-fork/src/abci.rs`).
- Scope: the two copies of the two-pass `encode_to_vec::<AbciStreamGreeting>` path, every kind (0 to 5) and
  every `GreetingHash` variant (`Signatures`, `Maps` with ring and B-tree maps, `Fixed`). Excluded: the
  transport framing after the wrapper, and size-counter overflow (it needs a value larger than memory).

The issue lists the greeting size and write encoders `0x2cd6de0` and `0x5820410` (with `0x2a01300` and
`0x5b3e0b0`) as unmatched. All four already have registered byte windows on main
(`node115-re005-vec-writer-2cd6de0`, `-5820410`, `-2a01300`, `-5b3e0b0`), as do the size passes
`0x2cd6aa0` and `0x58200f0`. What was missing is behaviour: the
[encoder source packet](../RE-017-node115-greeting-encoder-source/README.md) derived its wire contract from
static bytes and self-generated fixtures, without running target code. This packet runs these encoders as
target code and compares them with the crate.

| Role | `enc_a` | `enc_b` |
| --- | --- | --- |
| Outer decoder that builds the value | `0x2ceaf00` (decoder state in `rsi`) | `0x5821aa0` `decode_from_slice` |
| Two-pass `encode_to_vec` wrapper | `0x232b860` (value at `*rsi + 0x10`, an `Arc`) | `0x58238a0` (value at `rsi`) |
| Size pass (counter at encoder +0x10) | `0x2cd6aa0` | `0x58200f0` |
| Writer (`Vec<u8>` at encoder +0x10) | `0x2cd6de0` | `0x5820410` |
| Vec growth (`do_reserve_and_handle`, `finish_grow`) | `0x231e050`, `0x231dc90` | `0x5963a10`, `0x5963650` |
| `Fixed` writer (three records) | `0x2a01300` | `0x5b3e0b0` |

Each row first runs the copy's outer decoder on a wire input, so the encoder reads a native value that #115
itself built (byte vector, u64 fields, the inline 128-byte `GreetingHash` with its vectors, rings, B-tree
nodes or box). It then runs either:

- `two-pass`: the wrapper, which runs the size pass, allocates exactly the reported size and runs the writer;
- `grow`: the writer alone on an empty `Vec` (capacity 0, dangling pointer 1), so every growth step runs.

The decoders always build a ring map with head 0. `rotated(l,r)` rows therefore move the live rows of a
decoded ring so that its head is `l` (left map) or `r` (right map), in the same logical order, before
encoding. The rows then wrap around the buffer, and the ring writers take their wrapped-span branch.

123 functions run as target code: the six entry points and every call target found with `DISCOVER=1`. 54 of
them are reached in the encode phase (5,698 instructions, 4,710 interpreted there); the others are the
decoder chain of the earlier packets. `verify.py` checks that each one is an FDE start and records its
extent, and checks every GOT binding against `.rela.dyn`. Library calls are recorded test doubles:
malloc `0x6355830`, calloc `0x6355900`, realloc `0x635a7a0`, sized dealloc `0x635de30` (checks the size),
memcpy (GLOB_DAT `0x64df508`; memmove and memcmp are bound), the allocation-error handlers `0x141e264` and
`0x141e251`, which never return, and the core panic entries.

## Reproduce

```sh
p=research/work-items/RE-005-i3907-greeting-encode-emulation
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py          # rows, coverage and 11 target mutants must match (about a minute)
python3 -B $p/rust_mutants.py    # 5 wrong Rust models must fail
(cd src/bincode-fork && cargo test --offline --test greeting_encode_emulation_115)
(cd src/bincode-fork && cargo test --offline --features node115-writers --test greeting_encode_emulation_115)
```

This needs Python 3 with capstone and rustc 1.95.0. It was checked with Python 3.12.3 and capstone 5.0.7.
[offline.log](offline.log) holds the output.

## Evidence

[vectors.tsv](vectors.tsv) has 174 rows. Each copy runs 87: the 33 inputs in both modes, 5 refused
allocations, and 8 rotated ring values in both modes. Each row records the input, the status, the final capacity and length,
the written bytes (`=input` when they equal the wire input), the allocator calls of the decode phase and
every allocator call of the encode phase.

The 33 inputs:

1. Kinds 2 to 5 (one byte each).
2. Kind1 with its three u64 fields over every varint width (0, 1, 0xfa, 0xfb, 0xffff, 0x10000, 2^32 - 1,
   2^32, `u64::MAX`).
3. Kind0 with `Signatures`: byte vector lengths 0, 1, 250, 251, 300, 7 and 65,536 (every length width),
   u64 values over the widths, vector lengths (0,0), (1,0), (0,1), (2,3), (5,1), (17,9), (1,1). Signature
   limbs use every varint width.
4. Kind0 with `Maps`: 11 pairs of maps, sorted, reversed and with repeated keys, across the ring/B-tree
   split at 64 keys (from `([],[])` up to 140 and 160 rows).
5. Kind0 with `Fixed`: record fields over the widths.
6. Non-minimal varints on the wire: the outer tag (`fb 01 00`, `fc 03 00 00 00`, `fb 00 00`), the
   byte-vector length (`fd ...`), a u64 field, and the `GreetingHash` tag of each variant.
7. Rotated rings (8): a 3-row left ring with heads 1 and 2; a 64-row left ring with heads 1 and 63 (the
   right map is a tree); a 64-row right ring with head 32; two 12-row rings with heads (5, 11) and (11, 1);
   a 2-row ring with head 1.

### Observed behaviour

1. **The two copies agree on all 87 rows.** `verify.py` fails if any row differs. Copy B's size pass calls
   out-of-line size helpers (`0x58220e0` and others) where copy A's adds inline; the results are the same.
2. **Two-pass.** For every runnable input the size pass reports exactly the number of bytes the writer then
   writes. The wrapper makes one call, `malloc(size)`, and returns a vector with capacity equal to length.
   The writer never grows that vector. Every result word is 8 (`Ok`); neither pass produced an error.
3. **Growth.** From an empty vector each reservation takes `max(2 * cap, len + additional, 8)`
   (`0x231e050` / `0x5963a10`: `leaq (%rsi,%rsi)`, `cmova`, minimum 8 for one-byte elements). Example: a
   Kind0/`Signatures` value of 70 bytes grows `malloc(8)`, `realloc(8->36)`, `realloc(36->72)`: tag, length,
   u64 and inner tag fit in 8; the 32-byte first hash needs 36; the last hash needs 70, below 72.
4. **Wire order.** Kind0 writes the tag, the byte-vector length and bytes, the u64 at +0x98, then the hash.
   Kind1 writes the words at +0x18, +0x08, +0x10 in that order. `Fixed` writes three records of two usize
   fields and 2,048 bytes, with no count. Signatures write eight limbs as varints and the recovery byte.
5. **Maps.** Ring and B-tree maps encode the same way: the length, then the entries in key order. Because
   the decoders sort and deduplicate (the last repeated key wins), the 7 map inputs that are unsorted or
   repeat keys re-encode differently from the input; the other 4 round-trip exactly.
   A ring whose rows wrap around its buffer gives the same bytes and allocator calls as the unrotated ring:
   the writers (`0x24e84c0` and `0x24e8690`; `0x5827760` for the left map and `0x5827110` for the right)
   reduce the head modulo the capacity, write from the head to the end of the buffer, then from slot 0.
6. **Non-minimal input** is re-encoded with minimal varints (5 rows).
7. **Allocation failure.** A refused allocation reaches `0x141e264` with `(1, size)` and does not return:
   the wrapper's exact buffer (`two-pass`) and the first or a later growth step (`grow`). No error word and
   no partial vector reach the caller.

Coverage of the 54 functions reached in the encode phase is in [verification.json](verification.json).
Not reached: the error-forwarding arms after a failed callee (the writers and size helpers never fail),
the size-counter overflow panics, `0x2935c50` byte-order branches (37 of 134 instructions; the callers pass
byte order 0) and unwind landing pads.

### Target mutation controls

Eleven one-byte edits each change rows:

| Edit | Rows changed |
| --- | ---: |
| `0x2cd6aed` enc_a size pass `0x2cd6aa0`: unit-kind counter `incq -> decq` | 5 |
| `0x2cd6f67` enc_a writer `0x2cd6de0`: Kind4 marker byte 4 -> 5 | 2 |
| `0x5820587` enc_b writer `0x5820410`: Kind4 marker byte 4 -> 5 | 2 |
| `0x231e093` enc_a growth `0x231e050`: minimum non-zero capacity 8 -> 4 | 44 |
| `0x5963a53` enc_b growth `0x5963a10`: minimum non-zero capacity 8 -> 4 | 44 |
| `0x27026a2` enc_a maps `0x2702610`: the right map's ring/tree test reads the left map's word | 12 |
| `0x2a0131e` enc_a `Fixed` `0x2a01300`: first record field read from +0x808 instead of +0x800 | 4 |
| `0x5b3e0ce` enc_b `Fixed` `0x5b3e0b0`: first record field read from +0x808 instead of +0x800 | 4 |
| `0x2cd812b` enc_a signature `0x2cd80f0`: second limb read from +0x10 instead of +0x8 | 52 |
| `0x24e856a` enc_a left ring writer `0x24e84c0`: end of the wrapped span, 96 -> 48 bytes per row | 14 |
| `0x58271b8` enc_b right ring writer `0x5827110`: end of the wrapped span, 96 -> 48 bytes per row | 6 |

The last two edits change only rotated rows: 14 with a rotated left ring and 6 with a rotated right ring.
Without wrapping, the second span is empty and its end is the buffer start whatever the scale. This also
shows that `0x5827110` (called at `0x5ab7c48`, after `0x5827760` at `0x5ab7beb`) writes the right map.

## Implementation and comparison

[`src/bincode-fork/tests/greeting_encode_emulation_115.rs`](../../../src/bincode-fork/tests/greeting_encode_emulation_115.rs)
first checks that the `enc_a` and `enc_b` rows are equal. For each row it decodes the input with
`decode_from_slice::<AbciStreamGreeting>`, applies `GreetingHash::normalize_maps` (the target decoders hand
the encoder sorted, deduplicated maps), and encodes the value under a recording global allocator, with
`encode_to_vec` for `two-pass` rows and an `EncoderImpl` over an empty `VecWriter` for `grow` rows. It
compares the bytes, the capacity and length, and the complete ordered allocator call list, and for
`two-pass` rows also checks `encode_size` against the length. For refused rows it checks that the crate makes
the same calls up to the refused request and that the target's handler got that request's size with align 1.

The crate agrees on every row, with the default writers and with the `node115-writers` feature. No model
change was needed.

`rust_mutants.py` applies five wrong models to `abci.rs` and `enc.rs`. All five fail the test at run time:

- Kind1 fields written in memory order;
- an array length before the three `Fixed` records;
- a record's byte array written before its two fields;
- the first of repeated map keys kept;
- the Vec writer reserving exactly what each write needs.

## Results and limitations

- **Rows:** 174 (87 per copy; 82 runnable and 5 refused). The copies agree on all 87. Rust agrees on every row:
  bytes, capacity, length and allocator calls.
- **Mutants:** 11 of 11 target mutants and 5 of 5 Rust mutants are detected.
- **Not covered:**
  - The refused rows on the Rust side: Rust would abort, so only the calls before the refusal are compared.
    The default `VecWriter` uses `try_reserve` and would return `EncodeError::Other` instead of diverging;
    `node115-writers` diverges as #115 does. This was already recorded in `enc.rs`.
  - Size-counter overflow (`0x5822850`-style panics) and the error arms of the writers.
  - Rings with spare capacity (`cap > len`) and heads at or past the capacity: the decoders shrink rings
    to their length, and this packet only rotates within that buffer.
- **Next question:** run the `Option<Heartbeat...>` decoder `0x2702800` and its callee `0x2cf04a0` from the
  issue's list through the same harness, cutting the input at every field, and compare with the crate.
