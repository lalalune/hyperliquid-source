# RE-010 #3924: What do #115 order and cancel replies carry, and which JSON does the target write for a reply?

- Component ID: `action-dispatch` (issue #3924, task RE-010). This covers
  the reply step for success tags 0 (order) and 1 (cancel) and the JSON form
  of a reply.
- Target release and full SHA-256: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: investigation base
  `43e703fb2f955a3a2d314979f91aef8a6e66050b`. No reference source was used.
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
  - nine emulated JSON vectors.
- Scope excluded:
  - the fields of filled and resting statuses, which
    [RE-017-node115-replica-order-json](../RE-017-node115-replica-order-json/README.md)
    maps and which are not emulated here;
  - the MessagePack writer, covered by
    [RE-017-abci-res-variants-115](../RE-017-abci-res-variants-115/README.md);
  - the data writers of tags 2 to 13;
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
every statement of these packets that the nine cases reach.

## Reproduce

From the repository root on Linux x86-64, with Python 3.12.3, Capstone 5.0.7
and rustc 1.95.0 (59807616e 2026-04-14). The run takes about 3 s.

```sh
p=research/work-items/RE-010-node115-order-cancel-replies
python3 -B "$p/verify.py" > work/order-cancel-replies.log && cmp work/order-cancel-replies.log "$p/verify.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target/action-dispatch cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test replies
```

`verify.py --write` regenerates `wire.tsv` and `json-vectors.tsv`. The
default mode requires both files to equal the derived tables. It then
requires all 19 corruption controls to fail. Sixteen controls are static.
The other three patch code bytes or a jump table word and re-run the
emulation.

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

### Emulated vectors

`tools/x86_115.py` interprets `0x59227c0` with `rdi` set to a constructed
reply. `rsi` points to one word, a pointer to a `Vec<u8>` of capacity
0x2000.

- Every call to an FDE start runs as target code.
- Relocated data slots read their RELATIVE addends.
- The only stub is `memcpy`, found through its dynamic relocation.

The run executed 15 functions, listed in `verify.log`. The vector never
reallocated. `json-vectors.tsv` holds the nine outputs.

The vectors show:

- The output contains no whitespace. Keys come in the order `status`,
  `response` and `type`, `data`.
- Error text uses the short escapes for `"`, `\`, newline and tab. Byte
  0x07 becomes `\u0007`. Byte 0x7f and UTF-8 `é` are written raw.
- Empty arrays keep the `data.statuses` wrapper.
- A failed order item is `{"error": text}` and a successful cancel item is
  `"success"`.

The three emulated controls fail:

- Changing the envelope immediate from 15 to 14 sends the first error reply
  down the `ok` path, and the emulation stops on a read outside every
  mapping.
- Changing the length of `"success"` from 7 to 6 changes the vectors.
- Retargeting order table word 2 to arm 3 changes the vectors.

## Implementation and comparison

`src/action-dispatch/src/reply.rs` (MIT, independently written) adds:

- `SuccessReply::Order(Vec<OrderStatusReply>)` for tag 0 and
  `SuccessReply::Cancel(Vec<Option<ErrorReply>>)` for tag 1.
  `OrderStatusReply` models item tags 2, 3 and 4. Filled and resting items
  are not modelled.
- `from_result`, which now maps `HandlerResult::OrderRejected(code)` to an
  order reply with one error item. The item comes from
  `static_error_reply(code, flag)`, since the tables of copy 2 equal those of
  copy 1. It used to return None.
- `SUCCESS_TYPE_NAMES`, `ORDER_STATUS_NAMES` and `SuccessReply::type_name`.
- `response_json`, which writes the JSON form through serde derive with
  `tag = "status", content = "response"` and `tag = "type", content =
  "data"`. It returns None for the data writers it does not model: tags 2,
  5, 7, 10 and 11.

`tests/replies.rs` adds the following checks:

- The names must equal `wire.tsv`.
- The nine model replies must be byte-equal to `json-vectors.tsv`.
- The SetReferrer trace now also checks the JSON of all nine receipts.
- `OrderRejected(0x158)` with flag 1 must give one error item that forces
  `StaticConfig`.

[`node115-replica-response-json`](../../../src/node115-replica-response-json/src/entry.rs)
writes the error, default, token, spot and validatorVote arms by hand. It
has no order or cancel arm. This packet does not change it.

## Results and limitations

Change types: non-ui

Test results: on base `43e703fb2`, `verify.py` passed with 9 emulated cases,
15 executed functions and 19 of 19 controls rejected (`verify.log`). The full
`action-dispatch` debug suite passed 256 tests in 26 binaries, 6 of them in
`replies`. Clippy `--all-targets -D warnings` and rustfmt passed on both
changed Rust files.

Proof of change: before this packet, `OrderRejected` had no reply model and
replies had no JSON form. The static controls fail validation, and the three
emulated controls show that the vectors depend on the patched target bytes.

Runtime logs: `verify.log` is the complete offline output. The node and
visor were not executed. `tools/x86_115.py` interprets selected functions
from the ELF bytes. No network, keys or chain actions were used.

- Counts: 2 envelope variants, 15 success labels, 5 order item tags, 2
  cancel item forms and 9 emulated vectors. Of the 15 success arms, 8 have a
  reply model and 3 (tags 0, 1 and 14) have a JSON model.
- Unknown:
  - which handlers produce filled and resting items, and the text of their
    quantities (the normalization helper is not emulated);
  - which MessagePack mode and which transport the exchange API uses;
  - the data writers of tags 2 to 13.
- No progress gate is requested.

Next question: what does `0x51899c0` write for filled and resting items? To
answer it, emulate the filled and resting arms on 0x30-byte items, including
the quantity helper. Then compare the result with the field list of
RE-017-node115-replica-order-json.
