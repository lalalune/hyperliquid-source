# RE-010 #3924: Which #115 code writes order item tags 0 (filled) and 1 (resting), and how does a handler result carry them?

- Component ID: `action-dispatch` (issue #3924, task RE-010). This covers the
  writers of the 0x30-byte order status that the order item converter
  `0x3d72170 -> 0x420ca80` reads at +8 of each 0x70-byte item result.
- Target release and full SHA-256: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: investigation base
  `668a67e61e30720bea9dcf3d2fcf216459ef1aa9`. No reference source was used.
- Claim status: `verify.py` re-derives the observations from the ELF: FDE
  bodies, the tag stores, the divisor tables, a whole-`.text` caller census
  and the instructions after every call site. It also interprets the writers
  and the item converter with `tools/x86_115.py` on constructed inputs.
  Inferences are marked. Unknowns are listed under Results.
- Scope included: the four status writers, their 18 call sites, the item
  each site builds, 74 emulated writer vectors with the item converter's
  reply for each of the 60 successful ones, and the Rust mapping from a
  handler result to filled and resting replies.
- Scope excluded: the placement engine that produces the fills, the order
  consumers' grouping logic, the writers of tags 2 and 3 (stored directly
  by the consumers, see Results), the callers above the 12 functions, and
  error items whose text needs arguments.

[RE-010-node115-order-cancel-replies](../RE-010-node115-order-cancel-replies/README.md)
mapped the reply side of tags 0 and 1 and ended with this question.
[RE-010-node115-exchange-placement-results](../RE-010-node115-exchange-placement-results/README.md)
already lists the four writers as "reply helpers" of six collectors and
models their arithmetic in `src/exchange/src/placement.rs`. This packet
adds the complete caller census, the item each caller builds and the
action-dispatch side, and checks the writers independently.

## Reproduce

From the repository root on Linux x86-64, with Python 3.12.3, Capstone
5.0.7, NumPy 2.3.5 and rustc 1.95.0 (59807616e 2026-04-14). The verifier
runs in about 2 s.

```sh
p=research/work-items/RE-010-node115-order-status-writers
python3 -B "$p/verify.py" > work/order-status-writers.log && cmp work/order-status-writers.log "$p/verify.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target/action-dispatch cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test order_statuses --test replies
```

`verify.py --write` regenerates `sites.tsv` and `vectors.tsv`. The default
mode requires both files to equal the derived tables and then requires all
17 corruption controls to fail.

## Evidence

All addresses are linked ELF virtual addresses. FDE ranges are half-open.

### The four writers

| Writer | FDE | Kind | Fill stride | Tag store | Tag 1 | Tag 0 |
| --- | --- | --- | ---: | --- | --- | --- |
| `0x2d3abc0` | `..0x2d3aea7` | perp | 0x278 | `0x2d3ae6f` | `0x2d3ad8f` | `0x2d3ae59` |
| `0x5a22c10` | `..0x5a22ef0` | perp, timed copy | 0x278 | `0x5a22eb8` | `0x5a22ddf` | `0x5a22ea2` |
| `0x2d3aeb0` | `..0x2d3b1ab` | spot | 0x288 | `0x2d3b155` | `0x2d3b13f` | `0x2d3afee` |
| `0x5a22910` | `..0x5a22c0b` | spot, timed copy | 0x288 | `0x5a22bb5` | `0x5a22b9f` | `0x5a22a47` |

Observations, from the instructions `verify.py` checks:

- Arguments: `rdi` is the 0x30-byte output, `rsi` the successful placement
  payload and `rdx` the perp universe or the spot metadata.
- Each writer has exactly one `mov byte ptr [rdi], al`. The common tail copies
  17 bytes from payload +0x40 to out+1 (the optional client order ID), stores
  `xmm0` at out+0x18 and then the tag.
- Tag 1 is `movq xmm0, <oid>; mov al, 1`: the order ID (payload +0x38) goes to
  out+0x18. Tag 0 is reached after `mov qword ptr [rdi + 0x28], <oid>; xor
  eax, eax`, with `totalSz` in `xmm0` and `avgPx` at out+0x20.
- The writer reads the fill vector at payload +8 (pointer) and +0x10
  (length). Per fill it reads three `u64` values: the key, the size and the
  notional at +0x248, +0x250, +0x258 (perp) or +0x258, +0x260, +0x268 (spot).
- It returns tag 1 when there is no fill, when a later fill's key differs
  from the first, when the size sum is 0 or when it exceeds the notional
  sum. Otherwise it divides notional by size (unsigned, truncating) and
  converts both numbers to binary64.
- Each sum saturates at `u64::MAX`. An overflow first calls the diagnostic
  reporter `0x4524e40` (slot `0x64e4ea8`) with kind 0 and location
  `l1/src/qtys/mod.rs:831:1` (size) or `:833:1` (notional). Within one fill
  both additions run before the key comparison.
- Perp: the key is the asset. `key / 10000` must equal the universe word at
  +0x50 and `key % 10000` must be below its length (+0x10), or the writer
  panics through `0x1680c10` at `l1/src/perp_meta.rs:163:38`. The size
  decimals are byte +0x1d of the 32-byte row. `6 - decimals` panics through
  `0x1681e40` at `perp_meta.rs:287:28` when decimals exceed 6. Then
  `totalSz = size / T[decimals]` and `avgPx = (notional / size) / T[6 - decimals]`.
- Spot: the key is a pair index into 32-byte rows (+8 pointer, +0x10
  length), or `0x1680cbf` panics at `l1/src/spot_meta.rs:590:25`. The row
  holds a base and a quote token index (+0, +8) into 0x158-byte token rows
  (+0x20 pointer, +0x28 length), or `0x1680c10` panics at
  `spot_meta.rs:119:33`. With `b` = base token byte +0x48 and `q` = quote
  token byte +0x49, `q - b` panics at `spot_meta.rs:1055:9` when negative.
  Then `totalSz = size / T[b]` and `avgPx = (notional / size) / T[q - b]`.
- `T` is a table of 256 binary64 values with `T[0] = 1.0` and `T[k+1] =
  T[k] * 10.0`. The ordinary writers read it at `0x5ed748` and `0x60d448`,
  the timed copies at `0x91b7c0`. All three tables hold the same 256 values.
  `T[25]` is the first entry that differs from the nearest binary64 to 10^25.

Inference: the sums are the matched size and notional of the order's own
fills and the key is the fill's asset or pair. The exchange packet above
reaches the same reading from the collectors.

### 18 call sites

A scan of every `E8`/`E9` byte in `.text` whose rel32 target is a writer,
kept only where a linear sweep of the containing FDE decodes the call,
finds 18 calls and no tail jump. No RELATIVE relocation names a writer.
`sites.tsv` lists them. After each call the 0x30-byte output is loaded from
the output slot with three `movups` and placed at +8 of a result whose word at
+0 is 0x1a2 (`Ok`):

| Shape | Functions | Sites | Item |
| --- | --- | ---: | --- |
| consumer | `0x2c28f20`, `0x5561980`, `0x55650b0` | 6 | staged at the item's +8, then `imul rcx, rN, 0x70; mov word ptr [rax + rcx], 0x1a2` and copies to item +2.. (for example `0x2c2a62c`) |
| collector | `0x2703230`, `0x2703da0`, `0x5862ea0`, `0x5864200`, `0x5864c60`, `0x58655d0` | 6 | staged, `mov ax, 0x1a2`, then the shared join stores `ax` at item +0 of a 0x70-stride vector and copies the staged bytes to item +2.. |
| returned | `0x2c26ca0`, `0x555d440`, `0x555f0d0` | 6 | copied to a stack result with `mov word ptr [rsp + d], 0x1a2` and returned with word 0x1a2 |

Observations about the callers, from this census and the cited packets:

- `0x2c28f20` and `0x5561980` are the ordinary and timed order consumers of
  [RE-010-node115-order-batch-handler](../RE-010-node115-order-batch-handler/README.md).
  `0x55650b0` is the consumer of
  [RE-010-node115-order-group-admission](../RE-010-node115-order-group-admission/README.md).
  Their vectors become the `0x70`-byte items of success tag 0.
- The six collectors are those of the exchange packet above.
- `0x2c26ca0`, `0x555d440` and `0x555f0d0` are the three modify copies of
  [RE-006-node115-modify-cancel-replace](../RE-006-node115-modify-cancel-replace/README.md).
  `0x5862ce0` (the `batchModify` rows of that packet) writes each result of
  `0x555f0d0` into a 0x70-stride vector at `0x5862db0..0x5862dfe`. The
  single-modify row wrappers map word 0x1a2 to reply tag 14, so a single
  modify discards the status.

Inference: every filled or resting item that reaches `0x3d72170` comes from
one of these four writers. The census covers direct calls. A writer reached
only through a computed address that is neither a RELATIVE relocation nor
a rel32 call would be missed.

### Emulated vectors

`tools/x86_115.py` interprets each writer with `rdi`, `rsi` and `rdx`
pointing to constructed memory. Bytes the case does not set keep the marker
0xa5.

- The slots `0x64e4ea8`, `0x64df830`, `0x64df848` and `0x64df620` read
  their RELATIVE addends. The reporter is served as a recorder of its kind
  byte and location. The three panic entries stop the run and record the
  location.
- The writer must return `rdi`.
- Each successful output is placed at +8 of a 0x70-byte item with word 0x1a2
  at +0. `0x420ca80` is then interpreted with flag 0 and its 0x30-byte reply
  slot is recorded.

`vectors.tsv` holds 74 rows: 23 perp and 14 spot cases for each copy. 60
give an item (38 tag 0, 22 tag 1) and 14 panic. The timed copies give the
same bytes as the ordinary writers on all 37 cases. The cases cover:

- no fill, with and without a client order ID;
- one fill for every perp size decimal 0 to 6, and spot pairs with price
  decimals 3, 6, 8 and 55 (base byte 200, quote byte 255);
- two fills, a truncating quotient, size equal to notional, `u64::MAX`
  order ID with an all-`ff` client order ID, and a HIP-3 key `110005` with
  universe word 11;
- a differing key on the second and on the third fill, size 0 and size
  above notional (all tag 1);
- saturating sums with both reports, and a size overflow followed by a
  differing key, which reports and still gives tag 1;
- the seven panics: wrong DEX word, perp index out of range, size decimals
  7, spot pair out of range, quote or base token out of range, and quote
  byte below base byte.

The 17 controls fail:

- Writers: resting tag 1 to 0 (all four), filled tag via `mov al, 1`, `ja`
  to `jb` on the size test (perp, timed perp), `jne` to `je` on the key
  test, filled order ID at +0x20 (perp, timed spot), price table + 8, spot
  price decimals from byte +0x48, and `sub dl, cl` to `add dl, cl`.
- Item converter: filled order ID copied to +0x20 and resting order ID
  stored at +0x20.
- Census: the consumer call at `0x2c2a5da` retargeted, and collector word
  0x1a3.

## Implementation and comparison

`src/action-dispatch/src/reply.rs` (MIT, independently written) adds
`OrderStatus`, the 0x30-byte status at +8 of a successful item:

- `OrderStatus::placed(order_id, client_order_id, fill)` is the writers'
  tag choice. A fill summary (`totalSz`, `avgPx`) gives `Filled` (tag 0) and
  none gives `Resting` (tag 1). `WaitingForFill` and `WaitingForTrigger`
  are tags 2 and 3.
- Equality compares the binary64 fields by bit pattern, as `0x420ca80`
  copies them, so `HandlerResult` keeps `Eq`.
- `From<OrderStatus> for OrderStatusReply` is the successful arm of
  `0x420ca80`.

`src/action-dispatch/src/selection.rs` adds `HandlerResult::Orders(Vec<Result<OrderStatus, u16>>)`,
success tag 0 with one item per order. `SuccessReply::from_result` maps it to
`SuccessReply::Order`: a status becomes its reply item, an error tag goes
through `static_error_reply` with the caller's flag. As for
`OrderRejected`, an error whose text needs arguments gives None. The
fill arithmetic stays in `src/exchange/src/placement.rs`, whose
`PlacementReply` carries the order ID, the client order ID and the
optional fill summary that `OrderStatus::placed` takes.

`tests/order_statuses.rs` (MIT) reads `vectors.tsv`:

- Every successful row is rebuilt from its order ID, client order ID and,
  for tag 0, the two emulated quantities. The status must have the emulated
  tag, and its reply must equal the emulated `0x420ca80` slot in every
  defined field: tag, presence byte, 16 ID bytes when present, and the
  words at +0x18, +0x20 and +0x28.
- Each writer's rows plus one failed item (`0x6e`) go through
  `HandlerResult::Orders`, `from_result` and `response_json`. The JSON must
  equal a string built from the emulated fields with `quantity_text`.
  [RE-010-node115-order-cancel-replies](../RE-010-node115-order-cancel-replies/README.md)
  matched that JSON form and `quantity_text` to the emulated JSON writer.
- `Orders(vec![Err(0x6e)])` must equal `OrderRejected(0x6e)` for flags 0
  and 1.
- Four corrupted projections must miss: the opposite tag on all 60 rows,
  swapped quantities on the 38 filled rows, a dropped client order ID on
  all rows that have one, and an order ID off by one on all 60 rows.

## Results and limitations

Change types: non-ui

Test results: on base `c5a44ddb7`, `verify.py` passed with 18 call sites, 74
vectors and 17 of 17 controls rejected (`verify.log`). The `action-dispatch`
debug suite passed 284 tests in 34 binaries, 4 of them in `order_statuses` and
8 in `replies`. Clippy `--all-targets -D warnings` passed. The `exchange`
crate's `placement` and `trading` tests, which depend on `action-dispatch`,
passed.
`make verify` passed. `make catalogue-check` stopped on the byte evidence
digest of `RE-006-node115-orderbook-fde-rebuild/README.md`; it stops there
on the unmodified base too.

Proof of change: before this packet no handler result could carry a filled
or resting status, and `OrderStatusReply::Filled` and `Resting` were built
only by hand in tests. The emulated controls show that the vectors depend
on the patched target bytes.

Runtime logs: `verify.log` is the complete offline output. The node and
visor were not executed. No network, keys or chain actions were used.

- Counts: 4 writers, 3 divisor tables of 256 entries, 18 call sites in 12
  functions (6 consumer, 6 collector, 6 returned), 74 vectors (60 items, 14
  panics) and 17 controls.
- Observation not modelled in Rust: within one fill the target adds and
  reports before it compares the key. The exchange model's `totals` compares
  first and never reports, so a size overflow followed by a differing key
  gives the same tag 1 without the report (case `saturate_mixed`).
- Unknown:
  - where tags 2 and 3 come from in full. `0x2c28f20` stores tag 3 directly
    at `0x2c29a4d` and `0x2c29ee6` and `payload byte +0x51 XOR 3` at
    `0x2c2b6fd`; these paths are not yet mapped;
  - how the exchange's `PlacementBatch` errors map to native error tags;
  - which router entry turns the `batchModify` vector into reply tag 0.
- No progress gate is requested.

Next question: which `0x2c28f20` paths store tags 2 and 3, and from which
placement byte? Map the grouping dispatch around `0x2c29666` and the tag
`payload +0x51 XOR 3` at `0x2c2b42f`, then add the tag 2 and 3 items to
`HandlerResult::Orders`.
