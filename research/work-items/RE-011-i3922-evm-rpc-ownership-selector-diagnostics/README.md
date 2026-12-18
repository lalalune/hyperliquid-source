# RE-011 #3922: number-request diagnostic formatter closure

Component `evm-rpc`; Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `b659f4b9efc79b7f76fd80ae79360d08b696bdea` (coordinator/w10).
Static binary observations and independently authored MIT Rust; no target execution.

## Bounded question and overlap

What text does the count-by-number request use when its selector fails, and
which concrete formatter/data objects own it? The earlier worker commit
`a9ae788c9eaa649c5caee8b0a733acfd71da0d18` compared the complete number visitors
but deliberately emitted debug labels instead of the real selector diagnostics.
That packet is absent from this refreshed snapshot; its original evidence is
preserved in Git. Its count visitor's entire SHA and FDE match this replay,
and `git diff a9ae788c9 HEAD -- src/node115-block-number-text/src/lib.rs` is empty.
No binary/parser drift was found. This packet does not repeat the visitors' builds.

The current catalogue's evm-rpc scope, empty seed catalogue, count-map and
number-read packets, and sharded comparison records were inspected. The reader
and custom-error constructor already have dependency comparisons. The 43-byte
formatter had a prior anonymous `Debug` candidate with unresolved references
(`RE-002-node115-harness-rematch-01`). Here its complete data and compiler symbol
identify the **Display of a borrowed ParseIntError**. This is diagnostic ownership
and reference closure, not a claim that these are all new function bytes.

## Binary observations

All coordinates are original ELF VAs. `observations.json` records actual decoded
FDE/CIE/LSDA identities and complete body hashes for six relevant functions,
seven checked instruction edges, error-dispatch anchors and both full formatter
disassemblies. Linear decoding covers each FDE; internal direct jumps land on
instruction boundaries. This does not establish full exception/indirect CFGs.

The named count poll calls `0x1d73b60` at `0x2d0a46b`; its wrapper calls
`0x1f92200` at `0x1d73ba9`. Both typed-reader sites (`0x1f9238c`, `0x1f92546`)
call `0x26e9e00`, whose error path calls `0x2e326a0` at `0x26e9e90`.
Success from the text parser is outer tag 8. The error constructor maps tag 5
to the formatter loaded at `0x2e32729` (`0x143e6a0`) and tag 7 to the formatter
loaded at `0x2e32764` (`0x143de00`). Other error variants take another arm;
this packet does not claim their recovery. The previous text-parser evidence
establishes that number-text failures use tags 5 and 7.

`0x143e6a0..0x143e6cb` dereferences the borrowed integer error, indexes five
lengths at `0x45a248` and five relocated pointers at `0x63f53d8`, then tail-calls
`Formatter::pad` through GOT `0x64df720` (RELATIVE target `0x167fa70`).

| Kind | Text | Number-selector reachability |
| --- | --- | --- |
| 0 | cannot parse integer from empty string | empty digits after 0x |
| 1 | invalid digit found in string | malformed digits |
| 2 | number too large to fit in target type | u64 overflow |
| 3 | number too small to fit in target type | not produced by this u64 reader |
| 4 | number would be zero for non-zero type | not produced by this u64 reader |

`0x143de00..0x143de19` passes the 28 bytes at `0x45a217`,
`hex string without 0x prefix`, directly to the writer's +24 method.
It does not use `Formatter::pad`. Consequently explicit precision/width affects
integer diagnostics, but not the prefix diagnostic. Normal custom-error
formatting uses the default options; JSON line/column decoration is outside
this comparison.

## Fresh Rust comparison and controls

`probe.rs` supplies two complete formatter entrypoints and a selector diagnostic
adapter. Integer formatting reuses licensed Rust std; no private source or target
code bytes are copied into Rust. The new adapter is independently expressed and
checked against the unchanged repository text parser. The public Alloy 2.1.1
source at `src/node115-db/vendor/alloy-eips-2.1.1/src/eip1898.rs` is corroborating
context only, not evidence that #115 used that release.

| Body | Full FDE/compiler bytes | Raw equal | Equal outside relocation fields | Equal after placement |
| --- | ---: | ---: | ---: | ---: |
| integer_fmt | 43 | 31 | 31/31 | 43/43 |
| prefix_fmt | 25 | 21 | 21/21 | 25/25 |

The only placement operations are four actual four-byte PC32/GOTPCREL fields
from compiler ELF relocations, with their real -4 addends. No other bytes are
masked or changed. Length-table bytes and the prefix span compare directly.
Each source R_X86_64_64 pointer-table relocation resolves to the corresponding
complete diagnostic span; target pointers have type-8 RELATIVE relocations with
zero file bytes. All five loaded pointer bindings are accounted for, including
cross-CGU source symbol definitions. The data denominator is 289 bytes: 40 length,
40 pointer, 181 integer-text and 28 prefix-text bytes. This is not whole-ELF or
transitive helper identity; the writer and Formatter::pad bodies are not compared.

Two sequential fresh builds agree on source body hashes, relocations, placed
bytes and fixture output. Each executes only authored source and passes 13,346
selector fixtures: named/case variants, 0..4096 in three hex spellings including
64-digit padding, u64 maximum/overflow, invalid-before/after-overflow ordering,
empty/sign-only digits, non-ASCII and all Latin-1 insertions at four positions.
The oracle is prior target-grounded parser semantics plus the newly compared
message data, **not differential execution of the captured target**. All five
valid std integer error kinds, six width/precision boundaries and six rejecting
writers are tested. Invalid enum discriminants are never constructed/executed.
Static equality controls reject 68 code-byte mutations, four code-extent changes,
289 data-byte mutations and 16 data-extent changes. They test the comparison
boundary, not runtime memory-corruption behavior.

## Reproduce and verification

From repository root, with Python/Capstone/pyelftools and installed rustc 1.95.0:

```sh
python3 -B research/work-items/RE-011-i3922-evm-rpc-ownership-selector-diagnostics/replay.py
(cd research/work-items/RE-011-i3922-evm-rpc-ownership-selector-diagnostics && sha256sum -c MANIFEST.sha256)
```

No arguments, downloads or Cargo dependencies are required. Replay creates fresh
ignored work/ directories, compiles with `-O -C overflow-checks=yes -C lto=thin
-C codegen-units=2`, first saves compile-only objects with `-C save-temps
-C linker=true`, then separately builds/runs the authored fixtures. Two builds
run sequentially; build concurrency is limited to two. Default replay does not
rewrite evidence. `--record` prints the initial observation record. Exact compiler
and Capstone versions, original bytes, hashes and results are recorded.

`make doctor` and `make reproduce` passed. Baseline `make verify` failed on an
existing packet digest mismatch for `src/clearinghouse/src/margin_tiers.rs`;
see validation.txt for final status and focused checks. No unrelated fix,
registry update, generated-file edit or gate change is included.

Remaining gaps: complete selector reader/custom-error constructor linkage,
JSON error positions and envelopes, allocation/unwind behavior, full request
execution, writer/helper identity and whole-component equivalence. Next compare
the reader's integrated error conversion with the resolved formatter bindings;
the diagnostic adapter itself has behavioral checks, not a whole-function byte
comparison.
