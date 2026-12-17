# RPC frame read poll `0x5ab4390`: partial rebuild

Issue 3911, component `transport`. Target: Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Function: `0x5ab4390..0x5ab5b4d`, the async poll that reads one RPC frame.

**This is not a match.** The rebuilt body is one byte longer than the native one
and its instructions differ in the places listed below. No window is registered
or changed here. The existing registry entry for this function stays an
`extent-mismatch`.

## Result

| Measure | Node 115 | Rebuild |
| --- | ---: | ---: |
| Bytes | 6,077 | 6,078 |
| Instructions | 1,109 | 1,112 |
| Instructions equal in sequence | | 1,061 |
| The same, ignoring registers and stack slots | | 1,087 |

The two counts come from a sequence alignment of the disassembly. Call targets
and RIP-relative addresses are masked and not compared, so the counts measure
shape. They do not say that referents agree.

For comparison, the registered earlier body is 5,130 bytes, and the packet
[RE-012-i3911-b-rpc-alert](../RE-012-i3911-b-rpc-alert/README.md) reports 6,074.
Its instructions were not aligned here.

## What each choice is worth

[controls.py](controls.py) undoes one choice at a time and rebuilds. The
numbers are in [offline.log](offline.log).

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

## Limits

[critical](critical/src/lib.rs) is a stand-in for `0x150b310`. Only the argument
shape is modelled. [net-utils](net-utils) is a snapshot of `src/net-utils` with
experimental edits; it is not proposed as a replacement for that crate, and its
test suite was not run. Of the sibling polls, only the connect poll `0x5ab2680`
was tried, outside this packet: with `.await??` and the by-value elapsed helper
its rebuild had 402 instructions against 399, with 374 equal ignoring registers.
That was a development measurement and is not recorded here.

## Reproduce

Needs Rust 1.95.0, Python `capstone`, and a filled cargo cache (run `cargo
+1.95.0 fetch --locked` here once). From the repository root:

```sh
sh research/work-items/RE-012-node115-rpc-frame-read-poll-partial/build.sh /path/to/target
python3 research/work-items/RE-012-node115-rpc-frame-read-poll-partial/check.py /path/to/target --diff
python3 research/work-items/RE-012-node115-rpc-frame-read-poll-partial/controls.py /path/to/target
```

[records.json](records.json) holds the result.
