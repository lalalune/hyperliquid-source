# RE-015 #3921: node #115 never reads the weight of an /info request back

- Component ID: RE-015 `info-api` ([#3921](https://github.com/lalalune/hyperliquid-source/issues/3921)), behavior gate.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `origin/main` at `d4e3d21dbb00c2d0a2b336334554e5c5c5a98b4a`.
- Claim status: observation for the instruction facts and interpreted runs in `observations.txt`;
  inference that the record at `rsp+0xbd8` is the unwrapped request future.
- Scope included: the weight words of the handler `0x2e3ed10`, the tail `0x2e4081f..0x2e40df4`, the
  request drop `0x2df7c40`, and the search for 429 in `.text`.
- Scope excluded: anything in front of the handler. A connection or proxy limit outside
  `0x2e3ed10` is not examined.

## Question

Our `/info` server charged each request its table weight against a budget of 1200 per minute and
per client address, and answered `429 Too Many Requests` with a JSON body once the budget was
spent. Eight later fixes made different IPv6 spellings share a budget. The packet that added it
(`RE-015-node115-info-api-built-closure`) cites the weight table and the label
`handle_request_rate_limiter`, but no #115 instruction that compares a weight. Is there one?

## Reproduce

    python3 -B research/work-items/RE-015-i3921-info-weight-unread-115/verify.py

It needs capstone and the pinned ELF, takes about 10 seconds and never runs the target natively.

## Evidence

1. The handler loads the weight from the 55-entry table `0x618238` and stores it at state `+0x4b0`
   (`0x2e3fc38`), with 0 at `+0x4b8` (`0x2e3fc3f`). In the 1,723 instructions of the handler the
   only other access to these 16 bytes is one load, `0x2e408e1`.
2. That load goes to `rsp+0x60` (`0x2e408e9`) and on to `rsp+0xc30` (`0x2e40ab9`, `0x2e40abf`). No
   later handler instruction addresses the copy.
3. The bytes before the copy, `rsp+0xbe8..+0xc30`, are the 0x48-byte request value passed to the
   drop `0x2df7c40`. Run on null, number, string, array and object values, the drop frees every
   block at its size and never touches the 16 bytes behind the value.
4. The tail from "reply ready" to the return, interpreted with the weights 0, 2, 20, 60, 1200 and
   2^64-1 and the reply tags 0, 1, 2 and 4, gives the same status and the same 0x80-byte poll
   result for every weight. The status is 500 for tag 4 and 200 otherwise. The watch on both
   copies sees only the load at `0x2e408e1`.
5. `.text` has one instruction with the immediate 429: `cmp eax, 0x1ad` at `0x5c450ef`, a power of
   ten threshold (2^32 / 10^7) of the decimal scaler `0x5c45050`. No 16-bit rip-relative load reads
   429, and the text `rate limit exceeded` does not occur in the file.

`handle_request_rate_limiter` is the label of a timer whose result the handler ignores
(`RE-008-request-rate-limiter-observer-115`, `RE-008-info-request-timing-115`).

For tags 0, 1 and 2 the reply conversion `0x2b92590` is replaced by a recorder of its arguments;
for tag 4 it is interpreted. The drops `0x2de05e0` and `0x2de0fd0` of the futures inside the poll
state are replaced. Four mutated instructions are rejected.

## Rust result

- `src/info-api/src/router.rs`: `InfoRequestRateLimiter`, its budget and window, the 429 status and
  the address folding are removed. `INFO_REQUEST_WEIGHTS` stays as an authenticated table with a
  note that nothing reads the result.
- `src/hl-node/src/http_server.rs`: `/info` no longer answers 429.
- Tests send 200 more requests of each weight from one address and expect the first reply again.

## Consequence for operators

The reconstructed server no longer slows down a client that floods `/info`. This follows #115; a
deployment that wants a limit has to put one in front of the node.

## Remaining gaps

- No layer in front of the handler (axum service stack, accept loop, connection count) is checked.
- A 429 built by arithmetic or read from a table through a register is not excluded by item 5.
  Items 1 to 4 do not depend on it.
