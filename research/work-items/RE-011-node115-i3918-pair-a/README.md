# RE-011 #3918 · CoreWriter user membership and the 0x0810 call pair

Component `evm`, worker a. Linux x86-64 node #115 only,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
New Rust and checks are MIT. Base and reference source commit
`c46f43fc0e5afb0a7209083e0039c82aabd73194`.

Can Rust reproduce the complete user-state predicate reached by the CoreWriter
parser, including both direct calls? Can the same bindings explain the two
masked IndexMap calls of the existing core-user-exists read precompile?

| Original ELF VA, end exclusive | Compiler input | Equal bytes before → after | Unplaced fields |
| --- | --- | ---: | ---: |
| `0x46dc450..0x46dc4cf` | new [gate.rs](gate.rs) | 120 → **127 / 127** | 0 |
| `0x38e3cf0..0x38e41eb` | [archived 0x0810 Rust](../RE-011-node115-evm-identity-batch-2/harness/src/main.rs) | 1,170 → **1,176 / 1,275** | 26 of 28 |

One new complete raw-equal window. One existing relocation-qualified window,
still normalized-only. Zero unmatched among these two. No registry or gate changes.

## Baseline

The [prior CoreWriter work](../RE-011-i3918-corewriter-user-gate/README.md)
validated behavior. The [inventory](../RE-011-i3918-evm-function-inventory-115/inventory.tsv)
lists the predicate as a private callee of `0x38bf120`. The seed list is empty.
The base progress page reports 591 EVM windows. Direct [registry checks](registry.py)
on the base and local `origin/main` at `f43d954ab3a8ef2b46ae7274ebef8d4aa866a83e`
found 595 distinct aligned first-party EVM intervals each, zero registered
overlap with the predicate and the same precompile source digest. Both retain
extent mismatches at `0x3d48af0`, `0x3d49270`, `0x3d49a60`. Those separate
stores stay open. The checks used local refs only. Live PR counts and overlap
were unavailable offline. No submission was made.

## Evidence

Change types: non-ui

Test results: [validation.txt](validation.txt) records the base, environment, commands and successful replay. Repository-wide checks belong to the coordinator.

Proof of change: [records.json](records.json) retains input and build hashes, actual FDE records, byte differences, placements, remaining masks and negative results. [disassembly.txt](disassembly.txt) includes the entire new window, raw compiler symbol and relocation tables, outside witnesses and focused precompile excerpts.

Runtime logs: [offline checks](validation.txt) include the authored Rust driver. The node and the static comparison link were never run.

All addresses are original ELF VAs. The verifier maps `.text` through its section
header, follows `.eh_frame_hdr` to the CIE and FDE and checks the encoded start
and span. FDE `0xef66b4` covers file offset `0x46db450` for 127 bytes. All 40
instructions decode, with returns at +62, +65 and +126. The whole Rust FUNC
and its section have the same extent. The parser at `0x38c0205` passes
`[rbx+0x38]` and `rsp+0x1e0`, then branches to `0x38c02c6` on zero AL.

Observed length at map +16 selects empty (false), singleton (compare 16+4
bytes at row +72/+88), or a lookup using the words at +56/+64. The lookup
tag in RAX must equal one. The name `contains_user`, opaque [layout](layout.rs)
and Rust `Option<usize>` are compatible interpretations. Both measured Rust
bodies use the same key layout. The precompile's context differs from the parser's.

### Independent placement

The earlier precompile record already names destinations from the target.
This replay derives them without consulting its operand table or either
measured function's displacements. The addresses were known during research.

1. Recheck the complete [bucket](../RE-002-node115-indexmap-bucket-sites-link/README.md)
   and [hash](../RE-002-node115-indexmap-hash-calls-link/README.md) compiler
   witnesses against their own FDEs. Only one of the three 290-byte probes
   has stride `(i + 2*i) << 5` and key offsets +72/+88. This selects `0x3ed26e0`.
2. Exclude both measured FDEs. Scan the rest of `.text` for direct E8 references
   and validate each candidate by decoding from its containing FDE start.
   At `0x2d3d3dc`, `0x3be886d`, `0x4d9116d` and `0x4d9184d` the preceding
   call within 32 bytes goes to `0x4717440` and RAX feeds RSI. That hash
   passes length 20 to `0x45927a0`. This is evidence for the pairing, with no
   uniqueness claim for indirect calls or all possible implementations.
3. Resolve only R_X86_64_PLT32, four bytes each, signed little-endian
   `S - 4 - (start + field_offset)`. GNU ld independently links the new
   object with the two absolute symbols. Its complete [text](gate.bin) equals
   the calculation from [unlinked.bin](unlinked.bin) and all target bytes.

| Source | Hash call / field | Probe call / field |
| --- | --- | --- |
| CoreWriter | `0x46dc4ad` / +94 | `0x46dc4bb` / +108 |
| 0x0810 | `0x38e3f52` / +611 | `0x38e3f60` / +625 |

For 0x0810, start with all 1,275 bytes at offset 1,291 of the [prior object archive](../RE-011-node115-evm-identity-batch-2/body.bin).
The original two zero high bytes already agreed. [precompile.bin](precompile.bin)
gains six equal bytes. Only the 26 remaining four-byte fields itemized in
`records.json` are masked. All 1,171 unmasked bytes match. This archive was
rechecked, with no new ThinLTO build.

## Reproduce

Run from the repo root with the installed Rust 1.95.0 Linux x86-64 toolchain,
GNU binutils 2.47, Python 3.14.10 and Capstone 5.0.7. The optional registry
check needs both local Git commits. No Cargo dependencies or lockfile.

```sh
p=research/work-items/RE-011-node115-i3918-pair-a
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B "$p/registry.py"
rustfmt +1.95.0 --edition 2024 --check "$p"/{gate,layout,check}.rs
cmp -n 127 -i 0x46db450:0 artifacts/node/115/hl-node "$p/gate.bin"
```

[verify.py](verify.py) builds twice sequentially under ignored `work/i3918-pair-a/`.
The command is `rustc +1.95.0 --edition=2024 -Ccodegen-units=1 -O -Crelocation-model=static --crate-type=lib --emit=obj gate.rs`.
Both objects and GNU ld comparison links are byte-identical across builds.
Default replay checks five retained outputs. Only `--record` regenerates them.

[check.rs](check.rs) links the same unplaced object with test helpers. A
sentinel checks hash forwarding and call order. A linear scan checks the
recorded probe index and the caller result against all 380 [prior interpreted cases](../RE-011-i3918-corewriter-user-gate/hashed.tsv)
(304 hits, 76 misses). Empty, equal singleton and each of 160 single-bit
key differences bypass both helpers. These tests assume live aligned rows
and valid maps. They do not exercise the production hash or probe.

For each body, all five alternative destinations and two +8 shifts fail.
Truncation and a low-bit flip at every unmasked byte fail. The first Rust
attempt reversed the equality operands. Its same-size recompile differs at
ten non-call bytes, retained in the record. An initial verifier assertion
miscounted instructions as 41. Capstone and objdump both give 40.

## Limits and next question

Original Rust types, monomorphization ownership, whole parser and helper
integration, unwind identity, global linking and ELF identity remain open.
No progress gate requested. Next test the three masked Error-drop calls
in 0x0810 against independently established drop-glue placement.
