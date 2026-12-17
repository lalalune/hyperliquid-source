# RE-002 #11364 · Unwind records and exception tables of compared functions, in bulk

- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: rustc/cargo 1.95.0 (59807616e 2026-04-14), `--target x86_64-unknown-linux-gnu`, on an arm64 Mac
- **Question**: do the `.eh_frame` and `.gcc_except_table` records of functions whose code already matches
  also match the compiled objects, and can `.eh_frame_hdr` be derived?
- **Static only**: the node is parsed. The harness crates are compiled, never linked or run.

## Result

| | Functions | FDE bytes | Exception tables | Table bytes |
| --- | ---: | ---: | ---: | ---: |
| All FDEs of the node | 135,313 | 7,803,680 | 52,682 | 2,667,338 |
| Registered as compared, one complete FDE | 111,227 | 6,035,252 | 38,408 | 1,657,925 |
| Code rebuilt here and bound | 59,990 | 2,902,460 | 13,924 | 630,109 |
| **Unwind record equal** | 59,954 | 2,899,784 | 13,896 | 629,194 |
| Equal except for end-of-object padding | 36 | 2,676 | | 915 |
| Any other difference | 0 | 0 | | 0 |
| Equal, and the code is raw-equal in the registry | 41,597 | 1,734,296 | 4,047 | 87,164 |
| Equal, with fewer than 8 code bytes outside relocation fields | 418 | 8,420 | 0 | 0 |

`.eh_frame_hdr`: 1,082,516 of 1,082,516 bytes equal.

No compiled record differs from the node in any other way: no call site, landing pad, action, type entry,
personality or call frame instruction. [summary.json](summary.json) holds these numbers.

### `.eh_frame_hdr`

The 1,082,516 bytes follow from the 135,313 FDEs alone: version and encodings `01 1b 03 3b`, the distance to
`.eh_frame`, the count, then (function start, FDE) pairs relative to the section, sorted by start. The derived
section is equal byte for byte (SHA-256 `f5b75e576a2eb73c5f41dec52ace27c4a1f12ea57ed6468ab315140ba14c4bc9`).
It needs the final layout of `.text` and `.eh_frame`, so it proves nothing about the source. A rebuilt node gets
it right once the records are right.

### Four extra padding bytes mark the end of an object file

LLVM pads each FDE to four bytes and the last one of an object to eight. In the 326 sysroot objects with code
(3,595 FDEs), the 215 FDEs with four extra `DW_CFA_nop` bytes are all the last of their object, and no other FDE
has them. LLD keeps the bytes. The result `padding` is this difference only: the function is the last of its
codegen unit on one side and not on the other. The earlier unwind packets strip the same bytes.
457 FDEs of the node carry the mark. Each one ends an input object. Objects whose last FDE needs no extra bytes
are not marked, so 457 is a lower bound for the number of objects with FDEs.

## Method

[tools/unwind_compare_115.py](../../../tools/unwind_compare_115.py) reads a relocatable object or a linked image
with symbols, and compares one function with one node address:

```sh
python3 tools/unwind_compare_115.py OBJECT SYMBOL 0x2cd7d90
```

It compares the FDE range, the call frame program with padding, the CIE, the personality routine, and the
exception table byte for byte. Link-time pointers are compared by what they name: the LSDA pointer by the table
it selects, the personality and the type entries by symbol through their `DW.ref` slot. `rust_eh_personality` is
`0x5cad7b0`, a raw-equal window. The exit status is 0 if everything is equal, otherwise the result names the cause.

[compare.py](compare.py) does this in bulk. It compiles a harness crate and reads every ELF object of the build.
Each compiled function is compared with every registered window of the same length that has equal code outside the
relocation fields. That is the rule the registry uses for `relocation_qualified`. Only windows over one complete
FDE take part. [results.tsv](results.tsv) has one row per window: start, result, hash of the best compiled record,
number of distinct compiled records seen for that code, code bytes outside relocation fields, harness and symbol
number ([harnesses.tsv](harnesses.tsv), [symbols.tsv](symbols.tsv)).

Two changes make the crates build without a Linux C compiler: cargo gets an empty jemalloc library, and the linker is
`/usr/bin/true`. No Rust object depends on either.

## What this proves, and what it does not

- The binding is the code, not the call targets. The compiled function can be a twin of the registered source:
  another type, or another harness, with the same code. The table counts windows where only fewer than eight code
  bytes lie outside relocation fields; there the code identifies nothing and an equal record says little.
- If the code matches, the unwind record was equal in every case here. This agrees with the earlier packets, and it
  makes the record a weak extra test for a source whose code already matches. It is still needed for the section bytes.
- No compiled function had two different exception tables for the same code, so the table did not choose between
  candidates either.
- No code window is registered, and no acceptance gate changes. The registry schema has no place for these records yet;
  results.tsv is written so that a later change can import it.
- FDE bytes in the table include the 4-byte CIE pointer, the 4-byte start and, with a table, the 4-byte LSDA
  pointer. These are resolved, not compared as bytes. LSDA bytes exclude alignment between tables.

## Other unwind packets

[prior.tsv](prior.tsv) lists the windows that other packets compared one by one. They are not added to the totals
above. 564 windows from 13 packets. 237 of them were also rebuilt here, with the result 235 equal, 2 padding. The compiled bytes those packets committed (459 call frame programs, 173 exception tables) agree with the node records read by this tool, apart from trailing zeros; 0 disagree.

## Controls

[The test](../../../tests/test_unwind_comparison_115.py) writes node records into an object file and reads them back
through the object reader, then changes one part at a time: range, call frame program, padding, personality, type
name, call site. Every change is rejected with its own cause. A changed function start breaks the derived header in
one byte. `--check` recomputes every row of results.tsv from the node: an `equal` row must have the hash of
the node record, and any other row must not.

## Not rebuilt

This is the pilot: the sysroot objects and the first crates of [pilot.txt](pilot.txt). Compared functions without a
rebuilt object are the windows of the registry that are absent from results.tsv. The largest group is native C and C++
code (about 12,300 windows, mostly RocksDB and jemalloc), which needs the GCC and clang builds of its packets.

## Reproduce

```sh
p=research/work-items/RE-002-node115-unwind-comparison
python3 $p/compare.py --header --check          # no compiler needed
python3 $p/compare.py --sysroot --build $(cat $p/pilot.txt)
python3 $p/compare.py --report
python3 -m unittest tests.test_unwind_comparison_115 -v
(cd $p && shasum -a 256 -c MANIFEST.sha256)
```

The ledger of a run is kept in `work/unwind-comparison/`. `--report` writes the committed tables from it.
`CARGO_PROXY` and `RUSTC_PROXY` name the rustup proxies if they are not on `PATH`.
