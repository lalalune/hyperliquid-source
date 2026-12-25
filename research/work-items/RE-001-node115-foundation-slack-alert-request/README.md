# RE-001 · One HTTP request of the Slack alert sender (0x1585050, 0x15a0890) and its thread body (0x155fa10)

Foundation utilities, #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Component: foundation. Claim status: three compiled matches, no gate change.
Nothing is sent anywhere: the node is only read, and the harness is only compiled.

## Result

| FDE | Bytes | What it is | Codegen units | Outside relocation fields |
| --- | ---: | --- | ---: | --- |
| `0x1585050` | 2,360 | poll of one request, `tokio::time::timeout` called | 10 | equal |
| `0x15a0890` | 2,628 | poll of the same request, `tokio::time::timeout` inlined | 8 | equal |
| `0x155fa10` | 67 | thread body: moves both Strings into the alert future, calls `0x15d6fd0(false, future)` | 10 | equal |

5,055 bytes, 4,432 raw-equal. Both polls come from one source, [harness/src](harness/src). They are two copies of
one closure body in different compilation units of the node, and two unit counts of the harness give the two copies.

Each poll has two places where the node's linker replaced the load of a thread-local offset by an immediate
(`mov r14, -0x1130`, tokio's `CONTEXT`). `records.json` names that relaxation (`gottpoff-ie-le`) and
`tools/byte_progress.py` checks it. [rebuild.py](rebuild.py) also requires one offset for both places.

This completes the partial model of `0x15a0890` in `RE-009-node115-slack-alert-poll` (2,742 bytes, 270 differing lines).

## What the request does

- It sends `POST https://slack.com/api/chat.postMessage` with `Authorization` (the token) and
  `content-type: application/json`; the body is a clone of the prepared JSON String.
- The call runs under `lu::timeout` with 10 seconds and the name `slack alert request`. A timeout becomes
  `lu::timeout {name}: {e}`, an HTTP error is converted with `?`, and the response is dropped unread.
- After success it touches one lazily initialised static at `0x64f01c0`, the build arguments of `build_mode`.

[verify.py](verify.py) re-derives the callers, strings, the 10.0 and the thread-local offset ([static.log](static.log)).

## What fixed the source form

[forms.py](forms.py) builds each form and scores both targets ([forms.log](forms.log)). Only the form given is accepted for both.

- The request closure is `|| async { .. }`: it captures token, body and client by reference and reads them on the first poll.
- `timed` uses `.await.map_err(..)?`. A `match` with an early return gives 2,319 and 2,739 bytes.
- The start time is used after the wait. Without that use: 2,178 and 2,548 bytes.
- `0x15a0890` needs other users of anyhow's `format_err` in its unit. The node has them (`0x15a2030`, `0x15a20a0`,
  `0x15a3970`); the harness has the stand-ins `other_*`. Without them the poll has 2,621 bytes and seven differing lines.

## Limits

- The unit counts are properties of the harness, not of the node's build.
- All sized callees of `0x15a0890` have the target's size. For `0x1585050` three differ: hyper `Client::request`
  (1,396 against 1,440), tokio `poll_delay` (229 against 247) and the request `Builder` drop (185 against 365). The first
  two have the target's size in the other configuration.
- `0x15d6fd0`, called by `0x155fa10`, is `lu::block_on` in the harness: 5,439 bytes against 5,239, not matched.
- References to static data are recorded, not resolved. Local names, `timed`, `up` and `other_*` are inferences.
- The alert poll itself (`0x158cdc0`, 9,378 bytes, and `0x15a6680`, 8,235) stays unmatched.

## Reproduce

Rust 1.95.0, Python 3.12 with Capstone 5, `patch`, offline. Needed in the local cargo registry: the crates of
[harness/Cargo.lock](harness/Cargo.lock). `rebuild.py` checks the SHA-256 of the hyper 0.14.16 and hyper-tls 0.5.0
crate files, unpacks them and applies the patch of `RE-009-node115-http-client-new`.

```sh
P=research/work-items/RE-001-node115-foundation-slack-alert-request
python3 -B $P/verify.py
python3 -B $P/rebuild.py                       # replay the stored bodies and 16 negative controls
python3 -B $P/rebuild.py --build work/sar      # new directory; rebuild and compare with the stored result
python3 -B $P/forms.py work/sar-forms          # new directory; about eight minutes
```
