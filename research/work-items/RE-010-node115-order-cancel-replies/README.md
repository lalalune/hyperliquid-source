# RE-010 #3924: What do #115 order and cancel replies carry, and which JSON does the target write for a reply?

- Component ID: `action-dispatch` (issue #3924, task RE-010). This covers
  the reply step for success tags 0 (order) and 1 (cancel) and the JSON form
  of a reply.
- Target release and full SHA-256: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: investigation base
  `43e703fb2f955a3a2d314979f91aef8a6e66050b`; the filled, resting, quantity
  and growth additions use base `e4c86e43c865d6e347115b7055c6d019213b6a78`,
  the token, spot and validatorVote additions use base
  `515a6085c99c65e6067b523045eed25229aef62b`, and the createVault,
  createSubAccount, governanceProposal and twapCancel additions use base
  `7e0f0b34f89f9c2dbe76fa86128f849c679396e5`. No reference source was used.
- Claim status: `verify.py` re-reads the observations: FDE bodies, jump
  tables, serde variant records and literals. It also re-derives the bytes
  the target's own JSON writer produces when `tools/x86_115.py` interprets it
  on constructed replies. Inferences are marked. Unknowns are listed under
  Results.
- Scope included:
  - arms `+0x18e` and `+0x120` of the success converter `0x36aec00`;
  - the order item path `0x3d72170 -> 0x420ca80`;
  - the cancel item path `0x3d72990 -> 0x3d3a360`;
  - the serde_json chain from `0x59227c0`: the envelope, the 15
    `FActionSuccess` labels, and the order and cancel status arrays;
  - the filled and resting item fields, the quantity text helper
    `0x44a61d0` and the writer's buffer growth;
  - the token, spot and validatorVote data writers `0x5079ee0` and
    `0x5079cc0`;
  - the createVault, createSubAccount, governanceProposal and twapCancel
    data writers `0x506d150`, `0x5073b20` and `0x5098c90`;
  - 24 emulated JSON vectors and 80 emulated quantity texts;
  - a comparison of `response_json` and `node115-replica-response-json`
    with the emulated writer.
- Scope excluded:
  - quantities from 1e78 up (see Results);
  - the MessagePack writer, covered by
    [RE-017-abci-res-variants-115](../RE-017-abci-res-variants-115/README.md);
  - the data writers of tags 3, 4, 6, 12 and 13;
  - the handlers that build the 0x70-byte item results;
  - the transport that sends the bytes.

[RE-010-node115-action-error-replies](../RE-010-node115-action-error-replies/README.md)
mapped the arms of `0x36aec00` but left tags 0 and 1 and the API encoding open.
This packet answers its next question.

The following packets already describe parts of the JSON writer:

- the envelope branch:
  [RE-017-node115-replica-action-response-status](../RE-017-node115-replica-action-response-status/README.md);
- the 15 labels and their data writers:
  [RE-017-node115-replica-success-dispatch](../RE-017-node115-replica-success-dispatch/README.md);
- the order statuses:
  [RE-017-node115-replica-order-json](../RE-017-node115-replica-order-json/README.md);
- `0x51837d0` as the TWAP cancel status writer:
  [RE-017-node115-replica-twap-json](../RE-017-node115-replica-twap-json/README.md).

This packet re-checks only the writer facts that the Rust model consumes. It
adds two things: the converter step that produces the order and cancel items,
and the target writer's output on concrete inputs. Those outputs agree with
every statement of these packets that the cases reach. Case `order_re017` is
the fixture of RE-017-node115-replica-order-json, and the emulated bytes equal
the `res` object that its `order_wire.rs` expects.

## Reproduce

From the repository root on Linux x86-64, with Python 3.12.3, Capstone 5.0.7
and rustc 1.95.0 (59807616e 2026-04-14). The run takes about 13 s.

```sh
p=research/work-items/RE-010-node115-order-cancel-replies
python3 -B "$p/verify.py" > work/order-cancel-replies.log && cmp work/order-cancel-replies.log "$p/verify.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target/action-dispatch cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test replies
```

`verify.py --write` regenerates `wire.tsv`, `json-vectors.tsv` and
`quantity-vectors.tsv`. The default mode requires the three files to equal
the derived tables. It then requires all 40 corruption controls to fail.
Twenty-five controls are static. The other fifteen patch code or data bytes
and re-run the emulation of the cases they affect.

## Evidence

All addresses are linked ELF virtual addresses. FDE ranges are half-open.

### Converter arms

Words 0 and 1 of table `0x799db0` land at `0x36aec00+0x18e` (tag 0) and
`+0x120` (tag 1). Both arms run the same 15 instructions:

- store the flag byte `dl` at `[rsp+8]`;
- build a `vec::IntoIter` over the source `Vec`: capacity at +8, pointer
  at +0x10, length at +0x18, end at pointer + 0x70 × length;
- put `&flag` at iterator +0x20 and the output `Vec` at reply +8;
- call `0x3d72170` (tag 0) or `0x3d72990` (tag 1).

### Order items: `0x3d72170..0x3d72352` and `0x420ca80..0x420cb9f`

The output capacity is `(bytes >> 4) * 0x9249249249249250`, which equals
0x30 per 0x70-byte source item. The loop runs `movzx esi, byte [r15]` (the
flag through iterator +0x20), `call 0x420ca80`, then advances the source by
0x70 and the output by 0x30.

`0x420ca80` tests the word at +0. The value `0x1a2` means Ok, and byte +8 is
then the item tag:

| Tag | Name in JSON | What `0x420ca80` copies to the 0x30-byte item |
| ---: | --- | --- |
| 0 | `filled` | 17 bytes from +9 to out+1, and +0x20, +0x28, +0x30 to out+0x18, +0x20, +0x28 |
| 1 | `resting` | 17 bytes from +9 to out+1, and +0x20 to out+0x18 |
| 2 | `waitingForFill` | the tag only |
| 3 | `waitingForTrigger` | the tag only |
| 4 | `error` | built on the failure path below |

The tag is then stored at out+0.

Any other word is a native error. The function copies the 0x70 bytes to its
frame, runs `movzx edx, sil` (the flag), calls copy 2 `0x46de430` of the
error reply converter, stores the `String` at out+8..0x20, writes
`mov byte [out], 4` and drops the error with `0x42320d0`.

Inference: the 17 bytes are an optional 16-byte client order ID (a tag byte
and 16 bytes). The single 8-byte field of a resting item (+0x20) is its order
ID. RE-017-node115-replica-order-json lists `oid` and an optional `cloid` as
the resting fields.

### Cancel items: `0x3d72990..0x3d72a98` and `0x3d3a360..0x3d3a4f4`

The output capacity is 0x18 per item (`0x4924924924924928`). The extend
loop `0x3d3a360` reads `&flag` from closure +0x18. For an item whose word is
`0x1a2` it writes the capacity word `0x8000000000000000`, the `None` niche of
`Option<String>`. For any other item it loads the flag, calls copy 2, stores
the `String` and drops the error with `0x3d57b80`. The output stride is 0x18.

### JSON writer

| Step | Functions | Observation |
| --- | --- | --- |
| Envelope | `0x59227c0..0x5922998` | It runs `cmp byte [rdi], 0xf`. If equal, it uses record `0x64b66a0` = (`FSignedActionResult`, `err`, 1) and writes key `response` (`0x459540`) from the `String` at +8 through `0x509a4c0`. Otherwise it uses record `0x64b6678` = (`ok`, 0) and writes `response` through `0x5086930`, which tail-calls `0x4d8e0a0`. The key `status` is at `0x93807d`. |
| Success | `0x4d8e0a0..0x4d8eac8` | Table `0x914de4` has 15 arms. Arm k uses record `0x649c4f8 + 0x28k` = (`FActionSuccess`, label, k), and every arm except 14 writes key `data` (`0x45a158`). `wire.tsv` lists the labels and writers. |
| Order data | `0x5086350`, then `0x518a360`, `0x5094fe0` and `0x51899c0` | These write key `statuses` (`0x459590`) over a 0x30 stride and use the five-arm table `0x91d23c`. The error arm reads the pointer at +0x10 and the length at +0x18. |
| Cancel data | `0x5088bf0`, then `0x518a710`, `0x507b950` and `0x51837d0` | These write key `statuses` over a 0x18 stride. The sequence `xor eax, eax; cmp rax, [rdi]; jno` sends the `i64::MIN` niche to `"success"` (`0x91f27c`, 7 bytes). Otherwise it writes `{"error": text}` (`0x91f277`, 5 bytes) with the pointer at +8 and the length at +0x10. |

Each record holds an enum name, a variant name and a `u32` index. Inference:
they are serde `AdjacentlyTaggedEnumVariant` values, so `FSignedActionResult`
and `FActionSuccess` are derive-generated adjacently tagged enums.

### Filled and resting items: `0x51899c0`

Arms 0 (`0x51899e5`) and 1 (`0x5189cdc`) of table `0x91d23c` both start with
`movzx ebp, byte ptr [r14 + 1]`, the presence byte of the client order ID.
Each writes `{"name":{` and then a serde struct state `0x100` at `[rsp]` or
`[rsp + 0x10]`.

| Arm | Key | Literal | Value | Field writer |
| --- | --- | --- | --- | --- |
| filled | `totalSz` | `0x91f2d7` | binary64 at +0x18 | `0x507efc0` |
| filled | `avgPx` | `0x91f2de` | binary64 at +0x20 | `0x507efc0` |
| filled | `oid` | `0x91e438` | `u64` at +0x28 | `0x5077210` |
| filled | `cloid` | `0x91e452` | 16 bytes at +2 | `0x5241910 -> 0x507edc0` |
| resting | `oid` | `0x91e438` | `u64` at +0x18 | `0x5077210` |
| resting | `cloid` | `0x91e452` | 16 bytes at +2 | `0x507edc0` |

Both arms skip `cloid` when `bpl` is zero (`test bpl, bpl`). `0x5241950`
closes the two objects of the filled arm. `0x507edc0` writes `"0x"` and 32
lowercase hex digits through `0x4e1c250` (buffer 0x22 bytes, 16 input bytes).
It would write `null` for an absent ID, but the item writers never call it
then. These offsets match the order item converter above, which copies +0x20,
+0x28 and +0x30 of the result to +0x18, +0x20 and +0x28.

### Quantity text: `0x507efc0 -> 0x57cdcf0 -> 0x44a61d0`

`0x507efc0` writes the key and tail-calls `0x57cdcf0`. That function runs
`movsd xmm0, qword ptr [rdi]` and calls slot `0x64e5bd8` (RELATIVE
`0x44a61d0`) to get a `String`. It writes the `String` as a JSON string
through `0x50a3510`. It then frees the `String` through slot `0x64df4a0`
with pointer, capacity and 0.

`0x44a61d0` stores the value and the argument formatter from slot
`0x64e0a78` (`0x1688740`). It then calls slot `0x64df6e8` (`0x141e3a0`) with
template `0x459898` = `c5 20 00 00 70 0a 00 00`.

- Observation: `0x141e3a0` reads byte `0xc5` as one argument with a 4-byte
  flags word and a 2-byte precision. The flags are `0x70000020` and the
  precision is 10. A zero byte ends the template.
- Observation: `0x1688740` tests flag `0x10000000`. When it is set, it jumps
  to `0x167bc20` with the precision from formatter +0x16.
- Inference: the template is `{:.10}`, as
  [RE-015-node115-delegator-summary-json](../RE-015-node115-delegator-summary-json/README.md)
  found by compiling probes. The emulated texts below agree.

The helper then trims the text:

- while the last byte is `0` (`cmp byte ptr [r14 + rax - 1], 0x30`) and
  the last two bytes are not `.0` (`cmp word ptr [r14 + rax - 2], 0x302e`),
  it drops the last byte;
- a length-1 text `0` becomes empty, a case `{:.10}` never produces;
- a 4-byte text equal to `-0.0` (`cmp dword ptr [r14], 0x302e302d`) is
  replaced by a new 3-byte `String` `0.0`, and the old one is freed.

This is the post-format rule of
[RE-001-node115-order-status-nested-fields](../RE-001-node115-order-status-nested-fields/README.md).
That packet left the initial formatting open. The emulation runs it.

### Served calls and buffer growth

The helper allocates, so the emulation now serves these calls:

- `memcpy`, `memmove` and `memset` are served through their dynamic
  relocations.
- The allocator slots are served by a bump allocator that never reuses
  memory. `0x64df480` (`0x6355830`) is served as `malloc`, `0x64df588`
  (`0x635a7a0`) as `realloc` and `0x64df4a0` (`0x635de30`) as `sdallocx`.
- A free must name a live block, give its allocated size and pass flags 0.
- The slots `0x64df590`, `0x64df580` and `0x64df498` stop the emulation.
  None of them is called.

Inference: the roles follow from `finish_grow` `0x5963650`. It calls
`0x64df588` with the old pointer and the new size when the old capacity is
nonzero. Otherwise it calls `0x64df480` with the size. It uses the other two
slots only when the alignment is above 16 or above the size. The `String`
drops pass pointer, capacity and 0.

Each case runs twice.

1. The first run uses a `Vec<u8>` of capacity 0x10000 at a fixed address.
   It must neither reallocate nor leave a live block.
2. The second run starts from `Vec::new()`: capacity 0 and pointer 1. The
   writer grows it through `0x5963a10` and `0x5963650`. Afterwards the only
   live block must be the final buffer, with its capacity as size.

Both runs must give the same bytes. `verify.log` lists the final capacities,
from 64 for `default` to 4096 for `order_quantities`. All `String`s of the
helper are freed with their exact capacities.

### Token, spot and validatorVote: `0x5079ee0` and `0x5079cc0`

In `0x4d8e0a0`, `rbx` holds the reply. After its label, each of these arms
moves `rbx` to the data and calls the data writer with key `data`.

| Tag | Label | Record | Step | Data writer |
| ---: | --- | --- | --- | --- |
| 8 | `token` | `0x649c638` | `add rbx, 8` (`0x4d8e7e3`) | `0x5079ee0` |
| 9 | `spot` | `0x649c660` | `add rbx, 8` | `0x5079ee0` |
| 10 | `validatorVote` | `0x649c688` | `inc rbx` | `0x5079cc0` |

`0x5079ee0` writes the key and then the `u64` in decimal through
`0x4dfe400`. `0x5079cc0` loads the byte (`movzx ebp, byte ptr [rbx]`) and
tests bit 0 (`test bpl, 1` at `0x5079d6c`). It writes `true`
(`0x65757274`) when the bit is set and `false` (`0x736c6166`, `0x65`)
otherwise. These steps match the shapes `copy_8_at_8` and `copy_1_at_1` of
the success converter in RE-010-node115-action-error-replies.

### createVault, createSubAccount, governanceProposal and twapCancel

The same pattern holds for four more arms. `verify.py` checks each step and
call:

| Tag | Label | Record | Step | Data writer | Converter shape |
| ---: | --- | --- | --- | --- | --- |
| 2 | `createVault` | `0x649c548` | `inc rbx` (`0x4d8e401`) | `0x506d150` | `copy_20_at_1` |
| 5 | `twapCancel` | `0x649c5c0` | `add rbx, 8` (`0x4d8e5f7`) | `0x5098c90` | `nested_result_unit` |
| 7 | `createSubAccount` | `0x649c610` | `inc rbx` (`0x4d8e4fc`) | `0x506d150` | `copy_20_at_1` |
| 11 | `governanceProposal` | `0x649c6b0` | `inc rbx` (`0x4d8e20a`) | `0x5073b20` | `copy_32_at_1` |

- `0x506d150` runs `mov esi, 0x2a; mov ecx, 0x14; mov rdx, rbx` and calls
  `0x4e1c250`, the hex writer of the cloid field: 20 bytes into a 42-byte
  buffer. `0x5073b20` does the same with `0x42` and `0x20`: 32 bytes into
  66.
- `0x5098c90` writes the key and tail-calls `0x5184170` with the data
  pointer. `0x5184170` writes the key `status` (literal `0x91f283`, 6 bytes).
- In the success converter, a nested word 0x1a2 (`0x36aedf1`) sets `r15`
  to `0x8000000000000000` (`0x36aedfd`). `0x36aef0f` stores `r15` at +8 of
  the reply and 16 more bytes at +0x10. Inference: these are the capacity
  word (with the success niche), pointer and length of the error String; the
  emulated error case uses that layout.

### Emulated vectors

`tools/x86_115.py` interprets `0x59227c0` with `rdi` set to a constructed
reply. `rsi` points to one word, a pointer to the `Vec<u8>`.

- Every call to an FDE start other than the served allocator entries runs as
  target code. The formatting machinery of `core` is target code too.
- Relocated data slots read their RELATIVE addends.
- Item bytes that the converter does not write keep the marker `0xa5`. An
  absent client order ID keeps 16 bytes of `0x5a`.

The run executed 51 functions, listed in `verify.log`.
`json-vectors.tsv` holds the 24 outputs.

| Case | Content |
| --- | --- |
| first nine | as before: errors, `default`, error and waiting order items, cancel items |
| `order_re017` | the RE-017 fixture: all five item tags, a cloid ending in `af`, `u64::MAX`, escaped error text |
| `order_cloids` | IDs of all zero bytes, all `ff` bytes and mixed bytes |
| `order_oids` | 12 order IDs from 0 to `u64::MAX` |
| `order_quantities` | 40 values `v` as `totalSz` and `-v` (sign bit flipped) as `avgPx` |
| `error_ascii` | all 128 ASCII bytes in order, then a 2-, a 3- and a 4-byte UTF-8 character |
| `error_empty` | an empty error text |
| `token`, `spot` | `u64::MAX` and 2^63 at +8 |
| `validator_vote`, `validator_vote_false` | the bytes 1 and 0 at +1 |
| `create_vault` | 20 bytes `00 11 22 .. ff 0a 0b 0c 0d` at +1, the rest `0xa5` |
| `create_sub_account` | 19 zero bytes and `01` at +1 |
| `governance_proposal` | the 32 bytes `e0` to `ff` at +1 |
| `twap_cancel`, `twap_cancel_error` | capacity `0x8000000000000000` at +8, and the String `Invalid input length` |

`quantity-vectors.tsv` lists the 80 bit patterns of `order_quantities` with
their emulated text.

The vectors show:

- Filled fields come in the order `totalSz`, `avgPx`, `oid`, `cloid`, and
  resting fields in the order `oid`, `cloid`. An absent `cloid` is omitted.
- A `cloid` keeps leading zero bytes: `0x` and 32 lowercase hex digits.
- Order IDs are unsigned decimal.
- Quantities are quoted strings with at least one fraction digit: `12.5`,
  `100.0`, `0.0000000001`, `1000000000000000.0`, `1.0` for 0.99999999999.
- Rounding to 10 places takes exact ties to even: 2^-11 gives `0.0004882812`
  and 3·2^-11 gives `0.0014648438`.
- Values that round to zero lose their sign: `-0.0`, `-1e-11` and `-5e-324`
  give `0.0`. NaN gives `NaN` for either sign, and the infinities give `inf`
  and `-inf`.
- The output contains no whitespace. Keys come in the order `status`,
  `response` and `type`, `data`.
- Of the 128 ASCII bytes, the error text writer escapes exactly the 32
  bytes below 0x20, `"` and `\`. It writes `\b`, `\t`, `\n`, `\f` and `\r`
  as short escapes and the other 27 control bytes as `\u` and four
  lowercase hex digits. `/`, DEL and the UTF-8 sequences stay raw.
- Token and spot data are unsigned decimal numbers, and validatorVote data
  is a JSON bool.
- createVault and createSubAccount data are `0x` and 40 lowercase hex
  digits, governanceProposal data `0x` and 64, all in memory order with
  leading zero bytes kept.
- twapCancel data is `{"status":"success"}` or
  `{"status":{"error":text}}`, the cancel item forms inside a `status`
  object.
- Empty arrays keep the `data.statuses` wrapper.
- A failed order item is `{"error": text}` and a successful cancel item is
  `"success"`.

The fifteen emulated controls fail:

- Changing the envelope immediate from 15 to 14 sends the first error reply
  down the `ok` path, and the emulation stops on a read outside every
  mapping.
- Changing the length of `"success"` from 7 to 6 changes the vectors.
- Retargeting order table word 2 to arm 3 changes the vectors.
- A template precision of 9 changes the quantity vectors.
- Comparing the stop rule with `.1` changes the vectors (`100.`).
- Comparing the zero rule with `+0.0` changes the vectors (`-0.0` stays).
- Reading `avgPx` from +0x18 changes `order_re017`.
- Making the cloid skip unconditional changes `order_re017`.
- Reading the resting `oid` from +0x20 changes `order_oids`.
- Storing the grown pointer at +0x18 of the `Vec` stops the growth run on a
  write to address 1.
- Reading the token from +0x10 changes `token`.
- Testing bit 1 in `0x5079cc0` changes `validator_vote`.
- A hex length of 19 in `0x506d150` changes `create_vault`.
- A hex length of 31 in `0x5073b20` changes `governance_proposal`.
- Reading the twapCancel data from +0x10 changes both twapCancel vectors.

The static controls added with the filled and resting items change the
`avgPx` offset, the presence byte offset, the template precision, the stop
rule constant and the realloc slot of `finish_grow`. One more static control
changes the token step to 0x10. The data arm additions add three: the
createSubAccount step `inc rbx` becomes `dec rbx`, the governanceProposal
hex length becomes 31, and the twapCancel tail call is retargeted to
`0x51837d0`.

## Implementation and comparison

`src/action-dispatch/src/reply.rs` (MIT, independently written) adds:

- `SuccessReply::Order(Vec<OrderStatusReply>)` for tag 0 and
  `SuccessReply::Cancel(Vec<Option<ErrorReply>>)` for tag 1.
  `OrderStatusReply` models all five item tags. `Filled` holds two `f64`
  quantities, the order ID and an optional 16-byte client order ID.
  `Resting` holds the order ID and the optional ID. Because of the `f64`
  fields, `OrderStatusReply` and `SuccessReply` no longer derive `Eq`.
- `quantity_text`, the text of `0x44a61d0`: `format!("{value:.10}")`, the
  trim loop and the `-0.0` rule, written from the observed algorithm.
- `from_result`, which now maps `HandlerResult::OrderRejected(code)` to an
  order reply with one error item. The item comes from
  `static_error_reply(code, flag)`, since the tables of copy 2 equal those of
  copy 1. It used to return None.
- `SUCCESS_TYPE_NAMES`, `ORDER_STATUS_NAMES` and `SuccessReply::type_name`.
- `response_json`, which writes the JSON form through serde derive with
  `tag = "status", content = "response"` and `tag = "type", content =
  "data"`. Filled and resting items are struct variants. Their quantities
  go through `quantity_text` and their client order IDs through a
  prefixed lowercase hex writer, with `skip_serializing_if` for an absent
  ID. `DigestVote` (tag 10) is written as `validatorVote` with a JSON bool.
  `VaultCreated` (tag 2), `SubAccountCreated` (tag 7) and `ProposalCreated`
  (tag 11) are written as prefixed lowercase hex, and `TwapCancel` (tag 5)
  as a `status` object holding a cancel item. Every `SuccessReply` variant
  now has a JSON model.

`tests/replies.rs` adds the following checks:

- The names must equal `wire.tsv`.
- The 22 model replies must be byte-equal to `json-vectors.tsv`. The
  `order_quantities` reply is built from the bit patterns of
  `quantity-vectors.tsv`. Tags 8 and 9 have no reply model here, so the
  `token` and `spot` vectors are left to the test below.
- `quantity_text` must give all 80 texts. Six alternative renderers must
  each miss at least one: plain Display, no trimming, precision 9,
  precision 11, no `-0.0` rule, and a rule that also drops the final `.0`.
- Six field mutations of the `order_re017` reply must change its bytes.
  Quantities that round to a signed zero must not.
- The SetReferrer trace now also checks the JSON of all nine receipts.
- `OrderRejected(0x158)` with flag 1 must give one error item that forces
  `StaticConfig`.
- `VaultCreated`, `SubAccountCreated`, `ProposalCreated` and
  `TwapCancelRejected(0x158)` handler results must give the emulated JSON
  through `from_result`. A reversed address, a zero address, a changed last
  proposal byte and the swapped twapCancel outcomes must not.

Update: [RE-010-node115-order-status-writers](../RE-010-node115-order-status-writers/README.md)
extended `reply.rs` with `OrderStatus` and the `HandlerResult::Orders` arm of
`from_result`. `MANIFEST.sha256` pins the extended file. `tests/replies.rs`
is unchanged and still passes.

### Two JSON models against the emulated writer

[`node115-replica-response-json`](../../../src/node115-replica-response-json/src/entry.rs)
writes the error, default, token, spot and validatorVote arms by hand.
`response_json` writes the error, default, validatorVote, order and cancel
arms through serde. The shared arms are error, default and validatorVote.

The new test `src/node115-replica-response-json/tests/emulated.rs` (MIT)
writes ten cases with `write_entry` and removes the `{"user":null,"res":`
wrapper, which is outside `0x59227c0`. The cases are `error`,
`error_masked`, `error_escapes`, `error_ascii`, `error_empty`, `default`,
`token`, `spot`, `validator_vote` and `validator_vote_false`. Each must be
byte-equal to its vector. Five rewritten escape styles must not match
`error_ascii`: uppercase hex, an escaped `/`, `\b` written as `\u` and four
digits, an escaped DEL and an escaped `é`. A changed token value and the
spot label must not match `token`.

Result: both models give the target's bytes on every shared case, so neither
is wrong on the shared arms. The ASCII case covers every ASCII byte. The
models differ only in coverage: order and cancel exist only in
`action-dispatch`, and token and spot only in the replica crate. Neither
crate was removed or changed apart from the tests and the validatorVote arm
of `response_json`. The order arm of RE-017-node115-replica-order-json exists
only in that packet. It takes the quantities as already normalized text, and
its fixture equals case `order_re017`.

## Results and limitations

Change types: non-ui

Test results: on base `7e0f0b34f`, `verify.py` passed with 24 emulated
cases in both buffer modes, 51 executed functions and 40 of 40 controls
rejected (`verify.log`). The full `action-dispatch` debug suite passed 288
tests, 8 of them in `replies`. The `node115-replica-response-json` emulated
test still passes. Clippy `--all-targets -D warnings` and rustfmt passed.

Before the data arm additions, on base `515a6085c`, `verify.py` passed with
19 emulated cases, 46 executed functions and 34 of 34 controls rejected. The
full `action-dispatch` debug suite passed 269 tests in 31 binaries, 8 of them
in `replies`. The `node115-replica-response-json` suite passed 8 tests, one
of them in `emulated`. Clippy `--all-targets` reported nothing in the changed
Rust files, and rustfmt passed on all three.

Earlier versions of this packet passed with 9 cases, 15 functions and 19
controls (base `43e703fb2`) and with 13 cases, 43 functions and 31 controls
(base `e4c86e43c`). Their vectors are unchanged, and the 19 vectors of base
`515a6085c` are unchanged too.

Proof of change: before this packet, `OrderRejected` had no reply model and
replies had no JSON form. Before the data arm additions, `response_json`
returned None for tags 2, 5, 7 and 11. The static controls fail validation, and the
emulated controls show that the vectors depend on the patched target bytes.

Runtime logs: `verify.log` is the complete offline output. The node and
visor were not executed. `tools/x86_115.py` interprets selected functions
from the ELF bytes. No network, keys or chain actions were used.

- Counts: 2 envelope variants, 15 success labels, 5 order item tags, 2
  cancel item forms, 24 emulated vectors and 80 emulated quantity texts.
  Of the 15 success arms, 8 have a reply model. `response_json` models tags
  0, 1, 2, 5, 7, 10, 11 and 14, and the replica crate tags 8, 9, 10 and 14.
  All five order item tags have a JSON model.
- Limit: `1e78`, `1e80`, `1e100`, `1e200`, `1e300` and `f64::MAX` stop at
  `movss xmm1, xmm3` (`0x167df48`). That instruction is in the SSE shift loop
  of `0x167de30`, the bignum `mul_pow2` behind the exact formatter, and
  `tools/x86_115.py` does not decode it. The tested values up to `1e77` do
  not reach the loop. For larger values `quantity_text` relies on the
  inference that the target formats with the same `core` algorithm.
  Update: [RE-010-node115-quantity-text-bignum](../RE-010-node115-quantity-text-bignum/README.md)
  decodes the loop's three register forms locally. From 1 up, the loop
  first runs at 2^259 + 1 ulp. Values below 1 whose Grisu attempt gives up
  with a nine-digit operand at `0x1685dbd` also reach it and print `0.0`:
  k <= -88 (up to 2^-290, subnormals included), or k = -87 with a mantissa
  of at least 17917957937422434 (up to 2^-286). None of the 80 texts here is
  such a value (corrected after the round-2 and round-3 reviews). Its 342
  texts equal `quantity_text`.
- Unknown:
  - which handlers produce filled and resting items (since answered by
    [RE-010-node115-order-status-writers](../RE-010-node115-order-status-writers/README.md));
  - which MessagePack mode and which transport the exchange API uses;
  - the data writers of tags 3, 4, 6, 12 and 13;
  - error texts with arguments, which have no reply model.
- No progress gate is requested.

Next question: which handler results become filled and resting items? To
answer it, trace the writers of item tag bytes 0 and 1 at +8 of the 0x70-byte
results that `0x3d72170` consumes. Then map them to `HandlerResult`.
