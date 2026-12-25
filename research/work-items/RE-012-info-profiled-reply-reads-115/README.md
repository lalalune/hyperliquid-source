# RE-012 · #3921 · Six read closures under the profiled lock

Component `info-api`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; addresses are linked ELF VAs. Partial identity evidence.

## Result

| Closure | Extent | Bytes | Raw equal | Fields | Called from | Reader |
|---|---|---:|---:|---:|---|---|
| perpConciseAnnotations | 0x2a46780..0x2a46de7 | 1,639 | 1,445 | 49 | 0x29c91d9, 0x29c99e2 | 0x2cfa1e0 |
| tokenConciseAnnotations | 0x2a5b250..0x2a5b8b7 | 1,639 | 1,445 | 49 | 0x29bf929, 0x29c0132 | 0x2cfa3f0 |
| perpCategories | 0x2a3f080..0x2a3f6e7 | 1,639 | 1,445 | 49 | 0x29d0479, 0x29d0c82 | 0x2cf9fd0 |
| eth_usingBigBlocks flag | 0x2a38440..0x2a389ef | 1,455 | 1,281 | 44 | 0x2a24cba, 0x2a253bb | 0x2c68e80 |
| validatorL1Votes | 0x2a59830..0x2a59e8d | 1,629 | 1,433 | 49 | 0x29b6099, 0x29b68a2 | 0x2666fe0 |
| allPerpMetas | 0x2a36bc0..0x2a37264 | 1,700 | 1,504 | 49 | 0x29b9139, 0x29b9942 | 0x237b7f0 |

All six complete FDE ranges, 9,701 bytes, have zero differences outside
actual object relocations. Every four-byte field binds one symbol to one
destination, and the whole LSDA of each closure is byte-identical. The first
three were left open by [timed reads](../RE-012-info-timed-reads-115/README.md),
whose probe differed from the target in size and frame layout.

## What the bytes determine

- The closures are bodies passed to an outer lock scope with two call sites.
  Captures are lock, site and, for 0x2a38440, a user reference.
- `finish_sample` takes the measurement by value directly from the timed call.
  Naming that tuple first changes the frame from 0xd8 to 0xe8 bytes.
- The waiting-writer stamp at lock +0x118 is a plain load. A relaxed atomic
  load stops LLVM forwarding the reply buffer and changes the body.
- The untracked path returns early from the timed closure, so the reader call
  appears twice, before and after the clock reads.
- Cleanup separates three owners: the whole measurement, the reply, and the
  reply with its overlap. Each target destination was already identified as
  the matching cleanup in earlier packets.
- 0x2a38440 copies the 24-byte site and a 20-byte user, and returns the byte
  at +0x1c of the row found by 0x2c68e80.

- 0x2a36bc0 iterates the vector at chain +0x1330 with a 0x510-byte stride and
  passes `{start, end, chain}` to 0x237b7f0. Its reply is three words.

## Assumptions and models

Reader bodies, reply contents, the sampler, recorder, report initializer and
mode loader are models. `Reply` and `Rows` fix only 32 or 24 bytes,
8-byte alignment and out-of-line cleanup; their fields carry no claim. Request
names follow the [query map](../RE-015-node115-info-api-query-map/query-map.json). `CodeLocation` follows the
diagnostic type in `src/node115-base`. Binding `&self.tracking` once or
projecting it again before the recorder gives identical code, so the target
does not decide between them. The two spare constants for the scope are
probe scaffolding.

## Controls

`verify.py --controls` rejects a flipped opcode, a missing relocation, a split
binding, a changed LSDA byte, a changed constant pool and exchanged cleanup
bindings. It also compiles three source variants and requires each to differ:
an inclusive 3.0 second threshold, an atomic writer stamp and a named
measurement. Harness tests cover both paths, zero, early and future writer
stamps, and guard release when a reader panics. They run only the probe.

## Reproduce

rustc 1.95.0, LLVM 22.1.2, edition 2024, opt-level 3, ThinLTO, 16 codegen
units, overflow checks, locked offline dependencies, pyelftools 0.33.

```sh
p=research/work-items/RE-012-info-profiled-reply-reads-115
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/verify.py" --controls
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The comparator reuses the ELF, relocation and object checks of the
[transaction count packet](../RE-011-i3922-transaction-count-read/verify.py).
[records.json](records.json) holds fields, bindings, LSDA and raw differences.

## Owner correction

The registry credits 0x2a38440 to `evm-rpc`, not `info-api`. Its only
direct caller is 0x2a24be0 (evm-rpc), whose only caller is 0x2cff780
(evm-rpc), and the value it reads is the `eth_usingBigBlocks` flag. The
other five closures are called from foundation lock-scope wrappers
(0x29c9160, 0x29bf8b0, 0x29d0400, 0x29b6020, 0x29b90c0), and each wrapper
has a single caller in info-api (0x2978aa0, 0x29790d0, 0x297a730,
0x297a1e0, 0x297a980). The packet-level `component` field in
records.json still reads `info-api` for all six rows. `offline.log` records
the caller walk.

## Remaining gaps

Reader and cleanup bodies are matched or open in their own packets. Closures
that also copy a user into the capture are close but not claimed: 0x2a37dc0
and 0x2a55500 have the target size and differ in 18 bytes, where the target
copies the first 16 site bytes before the last 8. In 0x2a42a60 the probe lacks
one 32-byte copy kept for the cleanup path. Linked placement is open.
