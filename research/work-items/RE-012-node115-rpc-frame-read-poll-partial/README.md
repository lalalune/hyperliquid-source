# RPC frame read and connect polls: partial rebuilds

Issue 3911, component `transport`. Target: Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Functions: `0x5ab4390..0x5ab5b4d`, the async poll that reads one RPC frame, and
`0x5ab2680..0x5ab2e59`, the poll of `Client::connect`.

**Neither is a match.** Both rebuilt bodies differ from the native ones in the
places listed below. No window is registered or changed here. The existing
registry entries for both functions stay `extent-mismatch`.

## Result

| Measure | Frame, node 115 | Frame, rebuild | Connect, node 115 | Connect, rebuild |
| --- | ---: | ---: | ---: | ---: |
| Bytes | 6,077 | 6,078 | 2,009 | 2,055 |
| Instructions | 1,109 | 1,112 | 399 | 404 |
| Instructions equal in sequence | | 1,061 | | 364 |
| The same, ignoring registers and stack slots | | 1,087 | | 379 |

The two counts come from a sequence alignment of the disassembly. Call targets
and RIP-relative addresses are masked and not compared, so the counts measure
shape. They do not say that referents agree.

For comparison, the registered earlier frame body is 5,130 bytes, and the packet
[RE-012-i3911-b-rpc-alert](../RE-012-i3911-b-rpc-alert/README.md) reports 6,074.
The registered connect body from
[RE-012-node115-connect-poll](../RE-012-node115-connect-poll/README.md) is 2,066
bytes and 407 instructions. Neither was aligned here.

Each poll needs its own build. The `connect` feature of the driver selects the
connect roots; without it the frame roots are built. Two instances in one
build share the deadline bodies and outline them.

## What each choice is worth

[controls.py](controls.py) undoes one choice at a time and rebuilds. The
numbers are in [offline.log](offline.log). The frame poll:

| Build | Bytes | Instructions | Equal | Ignoring registers and stack |
| --- | ---: | ---: | ---: | ---: |
| As committed | 6,078 | 1,112 | 1,061 | 1,087 |
| `net-utils` in 24 units | 5,050 | 934 | 462 | 685 |
| Early `return Ok(body)` for a plain frame | 6,061 | 1,107 | 1,038 | 1,062 |
| Time formatted inline, no `now()` helper | 6,072 | 1,112 | 862 | 1,085 |
| `PROGRAM.as_str()` used directly in the poll | 6,071 | 1,112 | 1,056 | 1,083 |
| `start.elapsed()` in place of `since(start)` | 6,068 | 1,113 | 951 | 1,070 |
| Addition only saturating (`checked_add().unwrap_or(MAX)`) | 6,070 | 1,110 | 1,057 | 1,083 |
| Advance written `add(read, count)` | 6,078 | 1,112 | 1,059 | 1,085 |
| Chunk slice bound to a variable first | 6,078 | 1,112 | 1,060 | 1,086 |
| `anyhow!(format!(..))` for the limit error | 6,081 | 1,112 | 1,030 | 1,086 |

The connect poll, built with the `connect` feature:

| Build | Bytes | Instructions | Equal | Ignoring registers and stack |
| --- | ---: | ---: | ---: | ---: |
| Connect poll as committed | 2,055 | 404 | 364 | 379 |
| `net-utils` in 24 units | 1,567 | 316 | 179 | 260 |
| Shared measuring body (duration after the start time) | 2,043 | 402 | 273 | 374 |
| `.await??` in `Client::connect` | 2,056 | 405 | 358 | 372 |
| `start.elapsed()` in place of `since(start)` | 2,055 | 404 | 345 | 377 |

One codegen unit for `net-utils` matters most. Each source choice fits the
target better than the alternative listed. That does not prove it is the
original spelling.

Three findings are worth reusing on the sibling polls:

- **Elapsed time takes the start by value** (`fn since(start: Instant)`). Native
  loads the start before it calls the clock. With `start.elapsed()` the load
  comes after the call.
- **The program name comes from a non-generic helper** (`fn program()`). Used
  directly in the generic poll, the static is exported and read through the GOT,
  which takes a register and moves every later register choice.
- **The counter addition is checked, falling back to saturating**: both `cmovae`
  pairs at `0x5ab5551` and `0x5ab571a` now agree with native.

The snapshot also has these choices, with no control in this packet:

- The timeout wrapper is generic over the future output, so callers write
  `.await??`. Native keeps a three-way result tag.
- The reader struct is passed by value and destructured first.
- The over-limit error is a formatted string, not a typed `TcpError`.
- The poll is instantiated inside `net-utils`, not in the driver.

For the connect poll, two further choices have controls above:

- **The connect wrapper has its own measuring body**, which converts the
  duration before it reads the start time. The same order in the shared body
  lowers the frame poll from 1,061 to 996 equal instructions in development.
  The existing comments place the two wrappers at different lines of `lu.rs`.
- **`Client::connect` takes the two results in separate steps**
  (`.await?` and then `stream?`).

## Known differences

- Native spills the out pointer to `[rsp+0x48]` at entry and reloads it at each
  result write. The rebuild keeps it in `r15` first; the register choices in the
  decompress tail follow from that.
- At `0x5ab56c6` native tests the time formatter for `None` and for zero capacity
  in two branches. The rebuild has one `jle`. The matched print site at
  `0x5644c40` has the same two tests on its normal path, so the source around
  the print still differs. Building chrono, tokio or every crate at 1 or 4 units
  did not change this.
- Native shares one unwind tail at `0x5ab5b3d`; the rebuild repeats it twice.
- Thread-local offsets are immediates in native and GOT loads in the object file.
  These are link-time relaxations; no linked image was checked.
- Connect poll: native stores the wrapper arguments to the state and reloads them
  at `0x5ab286b..0x5ab2890`, and converts the duration after the start time
  (`0x5ab28b5`). The rebuild keeps them in registers and converts first. On
  expiry native joins the common tail (`cmp r14d,2; jae`) and frees the label
  there; the rebuild has a separate free (`je`). Stack slots `0x10` and `0x18`
  are swapped.

## Limits

[critical](critical/src/lib.rs) is a stand-in for `0x150b310`. Only the argument
shape is modelled. [net-utils](net-utils) is a snapshot of `src/net-utils` with
experimental edits; it is not proposed as a replacement for that crate, and its
test suite was not run. The listener frame poll `0x2b788e0` and the write
polls were not tried.

## Reproduce

Needs Rust 1.95.0, Python `capstone`, and a filled cargo cache (run `cargo
+1.95.0 fetch --locked` here once). From the repository root:

```sh
sh research/work-items/RE-012-node115-rpc-frame-read-poll-partial/build.sh /path/to/target
python3 research/work-items/RE-012-node115-rpc-frame-read-poll-partial/check.py /path/to/target --diff
sh research/work-items/RE-012-node115-rpc-frame-read-poll-partial/build.sh /path/to/target --features connect
python3 research/work-items/RE-012-node115-rpc-frame-read-poll-partial/check.py /path/to/target --connect --diff
python3 research/work-items/RE-012-node115-rpc-frame-read-poll-partial/controls.py /path/to/target
```

[records.json](records.json) holds the result.

## Timing observer and `tcp-reports` (2026-12-23)

Issue 3911 asked whether `tcp-reports` restores the timing code of the four large TCP polls, and said the
hypothesis is wrong if the rebuilt functions still make no call to the observer `0x47855c0`.
[observer_calls.py](observer_calls.py) and [observer.log](observer.log) record:

- In node 115, `0x47855c0` is reached only through the relative slot `0x64e7798` (no direct `call` or
  `jmp`). Five indirect calls go through it: one each in `0x2b788e0`, `0x2b7a290`, `0x5ab4390` and
  `0x5ab5be0`, and one at `0x2cb0078`, outside those four polls.
- This packet builds with `tcp-reports`. Its 6,078-byte frame poll calls `Compression::record` once,
  through a GOT slot, as `0x5ab4390` does at `0x5ab594e`. So the hypothesis holds for the frame poll.
- The controls `no_tcp_reports` and `connect_no_tcp_reports` remove the feature. Neither builds
  (`E0061`, the reporting argument disappears), so this packet gives no size without the feature.

The chunk-write and greeting-write packets were not rebuilt here.

