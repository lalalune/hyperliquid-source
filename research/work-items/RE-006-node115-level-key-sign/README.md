# RE-006 #3915 · The level-map key of a #115 book half: signed, bids negated

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static ELF VAs.
No windows are registered. The binary is never executed: [emulate.py](emulate.py)
interprets #115 code offline with `tools/x86_115.py`, and [emulate.log](emulate.log)
is its raw output.

Question: what is the key of a book half's level map, and how are bids and asks
stored? Are bid prices negated so that the best price comes first on both sides?

Answer: yes. The key is a signed nonzero 64-bit integer. The insert negates the
price for side byte 0 and keeps it for side byte 1. Each half is ordered by signed
key, and the best price of a half is the magnitude of its smallest key. Side 0's best
price is therefore its highest price, so side 0 is the bid half (inferred).

## What earlier packets already said

- RE-001-node115-spot-levels-27ccc70 and RE-001-node115-foundation-level-maps-hinted-5980c10
  (which matched the readers 0x5990340 and 0x5980c10) built the readers with a
  `NonZeroI64` key, from the decoder 0x33ed210. Both say the sign convention
  of the callers is open.
- RE-006-best-price-22f6370 matched the best-price readers. It says that both result words
  are the unsigned magnitude of each half's first key.
- RE-006-node115-side-size-walks found a price negated on one side only, in a per-user walk.
- `src/node115-orderbook` already keys `bids` and `asks` as `BTreeMap<i64, _>`, using
  `Side::signed_price_key` (`src/node115-assets/src/pdi.rs`): byte 0 is `Bid` and is negated,
  byte 1 is `Ask` and is kept. Its comment cites 0x5911890, but no packet had run that code.
- No crate under `src/` decodes book halves. `src/node115-abci` does not decode them
  either. The fam_a_decode harness in RE-008-fam-a-order-decoders still keys `Half::levels`
  by `Px`; that harness is a build device. Its README now points here.

## Observations

All of these are #115 code, run offline through `tools/x86_115.py` by `emulate.py` unless
marked static.

1. **Insert key** (0x5911890 and its twin 0x5911b30). The price is the word at order +0xb0
   and the side is the byte at order +0xd2. Static: `test rax, rax; js` branches to
   `Result::unwrap` with Location `l1/src/book/level.rs:32:54`. Then
   `mov rdx, rax; neg rdx; test ecx, ecx; cmovne rdx, rax` gives the key in rdx. The half
   is `book + 0xa8 + 32 * side`. The first call (0x4dc42f0 / 0x4dc52b0) is the level-map
   entry lookup. Emulated for prices 1, 99, 100, 105, 2^62, i64::MAX, 2^63 and u64::MAX,
   for both side bytes and both copies (32 cases):
   - side 0: key = -px, half +0xa8 (168);
   - side 1: key = +px, half +0xc8 (200);
   - px >= 2^63: panic at `l1/src/book/level.rs:32:54` on both sides, and no lookup.

   Static: the same 12-byte sequence (`4889c248f7da85c9480f45d0`) also occurs inlined at
   0x23ee260 (in 0x23ebea0) and at 0x23f32d4 (in 0x23f0a80). Both sites take the
   same `js` test, to `Result::unwrap` with the same Location (0x23f04fd, 0x23f5055),
   and the same `+0xa8 + 32 * side` half. These are the only four
   occurrences in `.text`. There is no zero test before the lookup.
2. **Key reader** (0x33ed210, `any_num` with the NonZero<i64> visitor, called from the
   level-map readers 0x5990340 and 0x5980c10). The marker kind and data are derived as at
   0x5990340+0xf9..+0x153; emulate.py reproduces that mapping in Python. Results for 41
   wire inputs:
   - Every integer form accepts any nonzero value that fits in i64, including i64::MIN
     (`d3 80..00`) and i64::MAX (`cf 7f..ff`, `d3 7f..ff`).
   - Zero in any form (`00`, `cc 00`, `cd`, `ce`, `cf`, `d0`, `d1`, `d2`, `d3`) is refused
     with `invalid_value(Unexpected::Unsigned(0))`, expected vtable 0x646c070 (whose +24
     method writes `a nonzero i64`, as RE-001-node115-spot-levels-27ccc70 found).
   - uint64 values of 2^63 and above are refused with `Unsigned(v)`.
   - f32/f64, nil and bool go to the invalid-type visitors.
   - str, bin, array and map return tag 2. The reader then takes its error path at
     0x5990340+0x17c.
   - Short input gives `failed to fill whole buffer`.
   The reader has no side check: any sign is accepted in either half.
3. **Best price** (0x22f6600 through `SmallMap::first`, 0x22f6370 stepping in place). Both
   forms give the same result on 9 two-half inputs. The inputs are the ring form (`cap`,
   `ptr`, `head`, `len`, 136-byte rows, including a wrapped ring) and the B-tree form (word 0 =
   i64::MIN, one leaf; keys at +0x588, len at +0x5e2; the real iterator 0x2389af0 runs).
   Each output word is |first key| (`neg; cmovs`), or 0 when the half is empty.
   - Bid keys -105, -100, -99 with ask keys 101, 102 give (105, 101).
   - A key of i64::MIN gives 2^63.
   - A key of 0 gives 0, the same as an empty half.
4. **Row order** (0x53e67a0, the insertion sort that `from_unique_rows` 0x4db2b80 calls
   for fewer than 21 rows; 21 or more go to 0x36f86a0 through GOT 0x64e8490, which was not
   emulated). It compares the first words of the rows with a signed `jge` at 0x53e6879, moves
   whole 136-byte rows, and keeps equal keys in input order. For example,
   `3,-5,MIN,MAX,-1,1,2^62,-2^62` sorts to `MIN,-2^62,-5,-1,1,3,2^62,MAX`.
5. **Controls** (`--self-test`). Each control flips one instruction byte, and every case
   line it changes is counted. All four are detected:
   - cmovne→cmove at 0x59118ea: 12 lines;
   - jge→jae at 0x53e6879: 2 lines;
   - cmovs→cmovns at 0x22f6726: 5 lines;
   - je→jne at 0x33ed435: 4 lines.

## Inferences

- In the source, the key type is probably `NonZero<i64>`, from the reader's visitor and
  error message. The price type is probably nonzero by construction, because the insert
  has no zero test. The insert form fits `NonZeroI64::try_from(px).unwrap()` followed by
  a conditional negation. Neither name is established.
- Side byte 0 is the bid half: its keys are negated, the half is sorted ascending, and the
  best price is taken from the smallest key, which makes it the highest price on that side.
  The byte-to-name mapping (0 = Bid) is an inference from this ordering, not a string.

## Comparison with our Rust

[`src/node115-orderbook/tests/level_key_sign_115.rs`](../../../src/node115-orderbook/tests/level_key_sign_115.rs)
reads [vectors.tsv](vectors.tsv), which `emulate.py --vectors` writes:

- Insert, 16 cases (0x5911890): `Side::signed_price_key` equals the #115 key on both
  sides, side byte 0 maps to `Bid`, and the half offset matches. A resting order at each
  price reports that price as `best_px`.
- Best price: we replay the 6 of 9 cases that a price can reach (bid keys negative and
  above i64::MIN, ask keys positive). `Book::best_px` equals the #115 words, with 0
  meaning `None`.
- Order, 4 cases: `i64` order with a stable sort equals the #115 row order and identities.
  The one-sided distinct inputs also go through `Book::l2_levels`.

Differences that remain (not fixed here):

- For px >= 2^63, #115 panics (`level.rs:32:54`). `Book::append_resting` and
  `insert_order` return `Err(Slab(NegativePriceKey))` and create no level. The test pins
  the refusal on both sides and records this difference. Turning ours into a panic would
  change an API that `tests/append_resting_atomicity.rs` checks.
- Keys that only a state file can hold are not reachable through our `Book`. That covers
  a bid key of i64::MIN, a key whose sign is wrong for its half, and a key of zero (which
  the #115 reader refuses). We have no level-map reader or writer under `src/`, so wire
  bytes and reader refusals are compared only against #115 here, not against our Rust.

## Unknowns

- The original Rust names of the key and price types, and of the side enum's variants.
- The sort path for 21 or more rows (0x36f86a0) was not emulated. Its comparison was not
  read either.
- The level-map writers (for example 0x23f89e0, 0x23f91c0) were not run. How they encode
  a negative bid key on the wire (expected: an rmp signed integer) is not observed here.
- The reader's behaviour for duplicate keys (the `duplicate key` path through
  from_unique_rows) was not emulated; RE-001-node115-l1map-signed-rows covers it statically.

## Reproduce

```sh
p=research/work-items/RE-006-node115-level-key-sign
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/emulate.py" --self-test > work/level-key-sign.log && cmp "$p/emulate.log" work/level-key-sign.log
python3 -B "$p/emulate.py" --vectors > /dev/null     # rewrites vectors.tsv
python3 -B -m unittest tests.test_level_key_sign_115
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-orderbook/Cargo.toml --test level_key_sign_115
```

Python 3.12 with the standard library only, run against `artifacts/node/115/hl-node`.
`load_image` checks the SHA-256. A run takes about 11 s.
