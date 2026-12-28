# RE-011 #3922 · What writes the override refusal and cleans it up?

Component `evm-rpc`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `0dc814bd53a8a555442cbe209318ecc47fb8f375`. All addresses are ELF virtual addresses.

The [remaining data list](../RE-002-i3922-evm-rpc-list-data-1226/left.tsv)
names 0x602e58, 0x6445a70 and 0x60eb1c for both workers. The first
two are the length and pointer tables in the earlier
[call](../RE-011-i3922-115-2a098b0/README.md) and
[estimate](../RE-011-i3922-115-2a07040/README.md) studies. The third
is the failure message that Rust's `ToString` emits if formatting fails.
It is separate from the three possible inner error texts.

## Evidence from the same source

[build.py](build.py) takes the enum and implementations from the
[vendored revm-bytecode source](../../../src/node115-db/vendor/revm-bytecode-41.0.0/src/eip7702.rs)
at SHA-256 `84f4e649d067db409b48e33e0458e4b82f81fa04512fe29260bb9948d8605bd2`.
It leaves out the unrelated constants and primitives imports. The
[probe](worker.rs) uses the Display implementation directly, without
the node or a table of extracted bytes as a build input. The local
response is an inferred model of two active arms. Its bypass and
owned vector provide control flow and cleanup, without claiming the
worker's complete types.

* In the single-unit object, `worker` initializes a String with words
  0, 1 and 0, then calls Formatter::write_str. Following the String
  vtable at +24 gives the 108-byte Write::write_str. Both node workers
  instead call that shape directly. Its existing serde_json label
  cannot distinguish these source contexts from code bytes alone.
* All 92 bytes of the three texts and the three u64 lengths agree in
  order. The three pointer fields are zero in the compiler object.
  The check resolves each compiler reference and each node RELATIVE
  addend separately. It does not infer that every reason is reachable.
* The compiler emits the 55 bytes at 0x60eb1c and the location
  `alloc/src/string.rs`, line 2916, column 14. The path includes the
  compiler revision. The node's 32-byte table at 0x644dcb8 describes
  a zero-sized, alignment-one value with a Debug function at +24.
  That slot resolves to 0x2b7ba60. The ThinLTO probe retains the
  Debug method through `describe` even when it optimizes out the
  formatting failure. Both profiles and their differences matter.

| Worker and FDE size | Direct writer call | Formatting failure | Shared cleanup | String on stack |
| --- | --- | --- | --- | --- |
| eth_call 0x2a098b0, 5,129 B | 0x2a0a6d5 | 0x2a0aa91 | 0x2a0abe7 | +0x410 |
| eth_estimateGas 0x2a07040, 10,343 B | 0x2a077fb | 0x2a091e0 | 0x2a097c8 | +0x590 |

For each worker [verify.py](verify.py) follows the test of AL to the
failure block. Both calls in that worker have cleanup-only entries
leading to the same landing pad. It skips the free at capacity zero.
Otherwise it loads the next word as the data pointer and calls through
0x64df4a0 with flags zero. The local probe checks capacity too, but
uses Rust's deallocator with alignment one. The analysis stops before
the rest of each worker's cleanup. The direct writer returns zero on
its normal path. The presence of a failure block does not establish
a request that takes it.

## Comparisons and limits

| Helper | FDE | Raw equal | Fixed equal | Unwind |
| --- | --- | ---: | ---: | --- |
| String write, both profiles | 0x2b7bd40 | 100/108 | 100/100 | equal |
| Reserve, ThinLTO | 0x231e050 | 130/142 | 130/130 | equal |
| Debug, ThinLTO | 0x2b7ba60 | 21/25 | 21/21 | equal |

Each helper comparison uses only the compiler's four-byte operand fields
and the repository unwind comparator. The compiler String writer references
the reserve function by symbol. The single-unit reserve and Debug bodies
are only 127 and 21 bytes. The ThinLTO worker calls reserve and memcpy
directly. Its reserve calls a 382-byte finish_grow where the node calls
233 bytes at 0x231dc90. This discrepancy remains open.

The local failure block matches 22 of 39 bytes raw and 22 of 23 outside
four compiler relocations. The one fixed difference at +25 is the stack
offset of the zero-sized error, 7 locally versus 31 and 63. It stays
in the comparison. Neither full worker is matched. No registration,
placement or gate change. Next compare the two workers' different
cleanup continuations following this common String release.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0, Python 3.12
and Capstone 5. Two fresh offline builds gave the [same results](offline.log).
The verifier rejects reversal of the two equal-length texts, 92 text
byte changes, every single-byte change in the compiled failure block
against each worker and both displaced landing pads. Only compiler
objects and read-only node data are inspected. No probe or captured
executable is run.

```sh
p=research/work-items/RE-011-i3922-override-formatter
out=$(mktemp -d)
unshare -Urn python3 -B "$p/build.py" "$out/probe"
unshare -Urn python3 -B "$p/verify.py" "$out/probe"
```
