# RE-012 #3911 · What compiled code shows about the operands of transport

- Component: `transport`, Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Parsed, never run.
- Question: the [identity closure](../RE-012-i3911-transport-identity-closure/README.md) counts 713 operands whose destination
  was only read from #115. Does a compiled object show that the same thing is there?
- Change types: non-ui. Test results: [offline.log](offline.log). No window, owner or gate changes.

## Result

A compiled function counts when its code equals #115 outside its relocation fields. For each field, the compiled symbol is
then compared with what #115 has at the destination of that field.

| Compiled symbol against #115 | 713 read fields | all 4,445 operands |
| --- | ---: | ---: |
| function with equal code, no second copy in #115 | 79 | 1,023 |
| function with equal code, several copies in #115 | 172 | 751 |
| constant, table or static with equal content, pointers followed | 124 | 812 |
| import of the same name | 49 | 344 |
| allocator entry point of the same name | 69 | 319 |
| **supported** | **493** | **3,249** |
| only a name: the compiled side is a stand-in, or differs | 120 | 874 |
| no compiled object for the function | 100 | 322 |
| **not supported** | **220** | **1,196** |

[open.tsv](open.tsv) lists the 220 with function, field, destination and compiled name. They are in 43 functions and reach 113
destinations; 34 are in 0x526d450. [bindings.tsv](bindings.tsv) has all 4,231 fields with a compiled record, 108 of them
thread-local offsets, which do not count as operands that leave the function.

## What this does not show

- **"Supported" is not "equal by content"** (note of 2026-12-27). The line *allocator entry point of the same name* counts operands whose symbol the build only
  declares: 69 of the 493 and 319 of the 3,249. Without them 424 and 2,930 remain, and these are upper bounds too, because the fields inside
  a callee, such as its own allocator calls, were not compared. Do not cite either pair as a strict count.
- **Equal code does not choose between copies.** For the 172 fields in the second row, #115 has another function with the same
  code outside its fields. The operand could belong to that other instance.
- The destination is read from #115 first and then compared. This is support for a read value, not a blind prediction.
- "Equal code" of a callee leaves out the callee's own fields. Constants are compared by content; a second equal constant
  elsewhere is possible and was not looked for.
- "Only a name" is not a difference found. Harness types often stand in for the original ones, so their drop glue and
  formatters have other bodies.
- 24 of the 248 functions have no row: 20 that no harness here gives, and 4 without an operand that leaves them
  (0x47614a0, 0x4783530, 0x4784980, 0x4810da0).
- The rows come from two states of main. 23 of the 92 builds were made on a62db8fae4, the others on
  53da82f129. Fifteen were made on both, and thirteen of these give the same rows for the functions of the older list. `alert`
  supports 11 fields more on the newer state and `evm-decode` gives 0x26ff830 again; the newer rows are used.

## A change that was tried and not made

Four report writers of `net_utils` have `Drop for Liner` as a call, while `src/node115-base/src/liner.rs` marks it `#[inline]`. The
attribute was not removed: without it `RE-012-i3911-rpc-store-constructor` loses 0x4f34f60 (369 bytes), 0x4f2cf20 (533) and
0x4ecfce0 (224). Eleven other harnesses were built with the change; one loses a 21-byte drop shape. The harness of the
validator writer did not build and is not measured.

## Reproduce

    p=research/work-items/RE-012-i3911-transport-compiled-operands
    python3 -B $p/verify.py               # both tables against #115, seven corrupted controls; about 20 seconds
    python3 -B $p/bindings.py DIR         # 92 builds, rustc 1.95.0, offline, about an hour
    python3 -B $p/bindings.py DIR --merge
    python3 -m unittest tests/test_transport_compiled_operands_3911_115.py
