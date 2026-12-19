# RE-012-i3911-rpc-exchange-outcomes: what the #115 RPC exchange returns and records after the client

- Component ID: `transport` (issue #3911)
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main `5de5e7f0fb`
- Claim status: observation (replayed #115 bytes). No Rust counterpart exists yet; nothing in `src/` models
  `ask_peer`, `RPC request error` or the `Peer response` record.
- Scope included: the validator RPC exchange `0x59f73d0` from the client teardown `0x59f8836` to its Ready
  output, for the 17 cases of [RE-012-i3911-client-read-replay](../RE-012-i3911-client-read-replay/README.md)
  and 3 conversion cases. This covers the output tag and text, the exchange error Display `0x5aa86a0`, the
  `Peer timed out` / `Peer response` records, and the node lock taken around them.
  Excluded: the record writers' bodies (`0x4e40220`, `0x4e3dda0`; see
  [RE-008-node115-clocked-consensus-records](../RE-008-node115-clocked-consensus-records/README.md)),
  the response conversion `0x4fae2f0`, the lock slow paths `0x64e01f8`/`0x64e0f38`, and the caller of the exchange.

## Question

The teardown packet stopped where the exchange hands its result to consensus code. What does the exchange
return for each client outcome, which record does it write, and under which lock?

## Reproduce

```bash
python3 research/work-items/RE-012-i3911-rpc-exchange-outcomes/verify.py --self-test
```

Python 3 with capstone, offline. `verify.py` runs the pinned bytes with `tools/x86_115.py` through the teardown
harness. The binary is never executed. The output is in [offline.log](offline.log).

## Evidence

### Harness additions over the teardown replay

Run as #115 code: the exchange error Display `0x5aa86a0` (slot `0x64ebf90`). The node lock's
`lock cmpxchg` forms (`0x59f8a8a`, `0x59f8b17`, `0x59f8d0e`, `0x59f8e13`) run in the interpreter.

The following are scripted, with their inputs recorded:
- the conversion `0x4fae2f0` (slot `0x64ebb80`). It returns N elements of `0x1b0` bytes, where the last 32
  bytes of element i are `(i+1)` repeated, or the niche `0x8000000000000000`.
- `core::fmt::write` `0x1680500` (slot `0x64df6f0`) and `<String as fmt::Write>::write_str` `0x59dbf00`
  (vtable `0x64b80b8` +0x18). Both append the rendered template to the String.
- anyhow Display `0x1456ae0`. A message error writes its message. Other errors write the harness
  placeholder `<client error kind/detail>`, which is not #115 text.
- the record writers `0x4e40220` and `0x4e3dda0`, recorded with the lock byte at the time of the call.
- the drop of the timed inner future `0x5a411d0` (`+0x1bc8`), recorded; execution continues.

The decoder can also return Ok with the niche `0x8000000000000000` in its first word (`Dn`). That case
reaches the `0x11` branch. Addresses use the client-read placeholder `H160(<hex>)`.

### Observations (20 cases)

The exchange always writes its output at `0x59f8e75..0x59f8ebd` and sets state byte `+0x29f8` to 1. The
first byte of the output is a tag:

| Cases | Tag | Payload | Record |
| --- | --- | --- | --- |
| 5 successes (conversion returns 2 elements) | `0x2e` | the converted vector (cap, ptr, len = 2) | `Peer response`, word = len 2, flag 1, last element's trailing 32 bytes |
| success, conversion returns 0 elements | `0x2e` | empty vector | `Peer response`, word 0, flag 0 |
| success, conversion returns the niche | `0x14` | — | `Peer response`, word = `&result`, flag 2 |
| decoder Ok with niche first word | `0x11` | — | `Peer response`, word = `&result`, flag 2 |
| unknown validator, connect error, write error, read I/O error, EOF, over limit, decode error, read deadline ×3, write deadline | `0x13` | String `RPC request error: {inner}` | `Peer response`, word = `&result`, flag 2 |
| exchange deadline (3.0 s) during the read | `0x13` | String `lu::timeout ask_peer: deadline has elapsed` | `Peer timed out` |

The `{inner}` texts that come from #115 code:
- unknown validator: `BUG: unknown validator: H160(…)`;
- over limit: `tcp::read_bytes over limit @@ [len: 40000001] @ [max_len: 40000000]`;
- deadlines: `lu::timeout TcpClient read|write <own> -> <validator>: rpc: deadline has elapsed`.

The other client errors show the harness placeholder. The prefix comes from variant `0x20` of `0x5aa86a0`
(`0x5aa8d4c..0x5aa8d98`, template `0x44dcc3`, argument `<&String as Display>` `0x4f0df50`). The timeout label
`ask_peer` is the 8-byte `&str` at `0x4594c8`, stored at `+0xe00` (`0x59f74d0`). The 3.0 s deadline is
`0x4008000000000000`, stored at `+0xdf8` (`0x59f7523`).

Binary-backed facts:
- **Order.** In every case the exchange first tears down the client and drops the timed inner future
  `+0x1bc8` (`0x59f8a04`). Only then does it lock and write the record. The drop sees `bpl` equal to the
  final tag (`0x2e`, `0x14`, `0x11`, `0x13`) or `0x2f` (exchange timeout).
- **One record per completed exchange.** The timeout path writes only `Peer timed out` (`0x59f8b0e`,
  label `0x93b226`, 14 bytes). Every other path writes only `Peer response` (`0x59f8e0a`, label `0x93b219`,
  13 bytes). Errors are included; they pass a pointer to the result (`rsp+0x1658`) with flag 2.
- **Record fields.** Both records carry the 20-byte validator (copied to `+0x29e4` at `0x59f744a`) and the
  40-byte request (copied to `+0x38` at `0x59f7468`). These equal the future's inputs in all 20 cases.
- **Lock.** Both writers run with the node lock held. The lock is reached through future `+0x30` (the node,
  `0x59f7446`) at node `+0x18`. Its byte at `+0x10` is 1 during the call and 0 after it in all 20 cases. The
  writer receives the lock object `+0x18`.
- **Clock.** The `Peer response` path calls `0x5c842e0(1)` and `0x5c84210` with the start time `+0xe10`
  (`0x59f7655`). The record fields above do not include their result.
- **Errors become strings.** A client error becomes `String` through anyhow Display (`0x59f8806`, tag
  `0x20`). The exchange error Display then wraps it, and the inner String is freed (`0x59f8957`). A
  timeout's anyhow error is displayed into a fresh String (`0x59f8b74`) and dropped through its vtable.
- Coverage: `0x59f73d0` 1,114/1,633 instructions executed (the client-read replay reached 885); 350 of
  them lie at or after `0x59f8836`.

Byte-patch controls (`--self-test`), each changing the observations:

| Control | Site | Cases changed |
| --- | --- | ---: |
| `cmp bpl,0x2f` to `0x2e` (timeout test) | `0x59f8a09` | 7 |
| `mov bpl,0x13` to `0x12` (error tag) | `0x59f895d` | 11 |
| `mov dl,2` to 3 (not-Ok record flag) | `0x59f8d3d` | 13 |
| `mov dl,1` to 3 (hash-present flag) | `0x59f8d6f` | 5 |
| `xor ecx,ecx` to `mov cl,1` (the `Peer response` unlock leaves the lock held) | `0x59f8e0f` | 19 |

## Implementation and comparison

Not yet implemented. `Client::exchange` in `src/net-utils/src/tcp/client.rs` returns the client result.
No Rust code maps it to these tags, wraps it in `RPC request error:`, or writes the records.

## Results and limitations

- 20 cases replayed to the Ready output; 5/5 controls change the observations.
- Behavior evidence only. No byte window, extent status or progress gate changes.
- Inference, not established: `0x2e` is the decoded-response variant, `0x13` the String error variant, and
  `0x11`/`0x14` "no value" outcomes of the decoder and the conversion. The Rust type names are unknown.
- Not covered: the conversion `0x4fae2f0` itself, the record writers, the elapsed value from `0x5c84210`,
  and the exchange's caller.
- Next question: implement this outcome mapping (tag, `RPC request error:` prefix, `ask_peer` timeout and the
  single record under the node lock) next to `Client::exchange`, once the consensus caller's types are mapped.
