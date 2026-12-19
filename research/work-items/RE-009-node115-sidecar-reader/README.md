# RE-009: #115 sidecar reader 0x422e730: is_file gate, `rmp` extension split, four `{path}: {error}` texts, 6,192-byte value

- Component ID: RE-009 storage and snapshots (issue #3910)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main `ff7b7e33e6` when checked; the review
  correction below was rechecked on `f758aa1a84`
- Claim status: observation for the extents, instruction facts, templates, call and reference
  inventories and the caller scan; inference for the role names of `0x1500c10`, `0x5cab560`,
  `0x159fca0`, `0x3332c00` and `0x43034f0`, taken from the cited packets; unresolved items are
  listed below.
- Scope included and excluded: the whole reader `0x422e730..0x422eab5` that the EVM load
  `0x38c2690` calls for `{row}/lt_hashes.json` (`0x38c2749`), and its four error wrappers.
  Excluded: the bodies of the path helper, the component iterator, the two std readers, the two
  decoders, the anyhow constructors and the Display entries; the unwind paths; the sibling readers
  `0x422e410` and `0x50db530`.

## Reproduce

```sh
python3 -B research/work-items/RE-009-node115-sidecar-reader/verify.py
```

Python 3.12.3, Capstone 5.0.7. The script reuses the ELF reader and fact checker of
[restore publication](../RE-009-node115-restore-publication-staging/README.md), checks the
SHA-256 and never runs the binary. A plain run must reproduce [records.json](records.json)
byte for byte; `--write` regenerates it. The log is in [validation.txt](validation.txt).

## Evidence

Addresses are virtual; every extent is an exact FDE. Each of the 61 instruction facts is
checked against every one-bit change of its bytes, all 8 bits of each byte. A mutant may pass
only if an encoding rule shows that the instruction ignores the flipped bit, and it must then
decode to the same instruction. The rules are REX.B with a RIP-relative operand, REX.X without a
SIB byte, REX.R when ModRM.reg is an opcode extension or absent, REX.W on a byte operation (or a
64-bit stack, near-branch or `movups` form), and the direction bit when ModRM.reg and r/m name
the same register. Any other accepted mutant fails the run. A `slot` fact is the near call
`ff /2` through a relocated slot, so the far call `ff /3` fails it. Templates use the compact
format pieces: a length-prefixed literal, `0xc0` for one argument, `0x00` at the end.

| Step | Observation |
| --- | --- |
| entry | `rbx` keeps the result pointer (`0x422e74d`). Slot `0x64e0948` → `0x1500c10` builds an owned path at `rsp+8` (`0x422e758`); slot `0x64e0950` → `0x1500d20` (is_file) tests it (`0x422e76e`). |
| not a regular file | `je 0x422e786`. `format_inner` (slot `0x64df6e8` → `0x141e3a0`, `0x422e7dd`) formats the template `0x43b857` (`{}`) over a nested argument list whose template is `0x446b15`, `missing file: {}`, with the path through the String Display entry `0x41d5360`. `call 0x43030c0` (`0x422e7e8`) wraps the String; `jmp 0x422e915` stores it at `[rbx+8]` with tag 1 at `[rbx]`. |
| extension | A record `{path, 6 at +0x10, 0x0201 at +0x38, root flag at +0x3a}` goes to slot `0x64e0938` → `0x5cab560` (`0x422e82a`); the root flag is `len != 0 && path[0] == '/'` (`0x422e77d`). Only result tag 9 continues (`0x422e830`). A name of length 2 equal to `..` (`0x422e845`, `0x422e84b`), no dot in a backward scan (`0x422e86c`), or a dot at index 0 (`0x422e875`) skips the test. Otherwise `0x159fca0` compares the bytes after the last dot with `rmp` (`0x7c95c0`, `ecx = 3`, `0x422e88c`). |
| `rmp` arm | Slot `0x64e09b8` → `0x5ca4d50` (`0x422e8a7`), which the [std census](../RE-002-node115-thinlto-std-vendor-census/README.md) names `std::fs::read::inner`. A first word of `i64::MIN` (`jno` at `0x422e8c3`) goes to wrapper `0x422ecc0`; otherwise `0x3332c00` decodes (`0x422e9f7`, record with byte 1 at +0x20 and word `0x20` at +0x22) and its error goes to `0x422eac0`. |
| other extensions, including `json` | Slot `0x64e09c0` → `0x5ca4940` (`0x422e8ea`), `std::fs::read_to_string::inner` in the same census. An error goes to `0x422eb70`; otherwise `0x3ef1790` decodes (`0x422e97a`), the JSON end check compared in [checkpoint hash cache](../RE-009-node115-checkpoint-hash-cache/README.md) (277 of 277 bytes after masking); its error goes to `0x422ebf0`. |
| success | `memcpy` (`0x422ea4c`, the import slot `0x64df508`) copies `0x1828` bytes to `[rbx+0x10]`, `[rbx+8]` receives the decoder's first word and `[rbx]` tag 0. The value is 8 + 0x1828 = 6,192 bytes, which is `3 × (8 + 8 + 2,048)`. |
| wrappers | Each receives the reader's path (`rdi`) and the error (`rsi`), builds the argument pair (path through `0x41d5360`, error through its Display slot) and calls `0x43034f0` once. Templates: `read: {}: {}` (`0x43dbe3`, io::Error Display `0x64df4b0` → `0x5ca84b0`), `rmp_from_slice: {}: {}` (`0x438861`, slot `0x64e0a40` → `0x5c3ee30`), `read_to_string: {}: {}` (`0x43aa89`, io::Error) and `serde_json::from_str: {}: {}` (`0x434554`, slot `0x64e01a8` → `0x5c54b60`). The JSON wrapper frees the 0x28-byte error box (`0x422ec66`). The ABCI reader `0x422e410` calls the same four wrappers; [state read](../RE-009-abci-state-read-115/README.md) recorded their literal prefixes and cleanup, and this packet adds the complete templates and the argument order. |
| callers | The only rel32 call to `0x422e730` that starts a decoded instruction inside an FDE is `0x38c2749`, the load. |

### Inferences

- The reader is `read(path) -> Result<T, anyhow::Error>` with T of 6,192 bytes, the size of
  `LtHashes` in [lt_hash.rs](../../../src/node115-abci/src/lt_hash.rs). Its error texts are
  `missing file: {path}`, `read: {path}: {error}`, `rmp_from_slice: {path}: {error}`,
  `read_to_string: {path}: {error}` and `serde_json::from_str: {path}: {error}`.
  `0x43030c0` and `0x43034f0` are the anyhow String constructor and format entry of the
  [scan errors](../RE-009-node115-checkpoint-scan-errors/README.md) and
  [state writer](../RE-016-state-writer-115/README.md) packets.
- The extension test is std's `Path::extension` compared case-insensitively with `rmp`: the record
  matches a Unix `Components` value (no prefix, front StartDir, back Body, root flag), tag 9 is
  `Component::Normal`, and the `..`, last-dot and leading-dot rules are those of the file-name
  split. The same shape occurs in [path loader](../RE-016-path-loader-115/README.md) `0x422e410`
  and [cache read routing](../RE-001-node115-cache-read-routing/README.md) `0x50db530`.
- For this caller the path always ends in `/lt_hashes.json` (template `0x44f3c9`, see
  [admission](../RE-009-node115-restore-mode1-admission/README.md)), so the `rmp` arm cannot
  run. A directory, FIFO, socket or missing path is rejected by is_file before any read; nothing
  blocks on a FIFO. A file that is not UTF-8 fails in read_to_string; text that is not the
  expected JSON fails in the decoder. Every failure reaches the rebuild at `0x38c274e`.

### Unresolved

- Whether `0x1500c10` changes the path for this caller; the
  [restart packet](../RE-001-node115-foundation-restart/README.md) reports that it expands a leading
  `~/`, which `{row}/lt_hashes.json` from the checkpoint scan does not have.
- The bodies of `0x5cab560`, `0x159fca0` and `0x3332c00`, and the exact layout of the 6,192 bytes.

## Implementation and comparison

`read_sidecar` in [cache.rs](../../../src/node115-db/checkpoint-hash/cache.rs) models the JSON
arm for `{dir}/lt_hashes.json`: is_file first (`missing file: {path}`), then read_to_string
(`read_to_string: {path}: {error}`) and the JSON reader with its end check
(`serde_json::from_str: {path}: {error}`). It omits the `rmp` arm, which this name cannot reach,
the `~/` expansion of `0x1500c10` and the 10,000-byte cut of the missing-file text: `0x422e7ba`
passes `0x41ca900` as the formatter of the nested arguments, and that function stores
`0x2710` (`0x41ca909`) and appends `[...]` (`0x7c7014`). The anyhow error is a String here.
Three tests in [tests/cache.rs](../../../src/node115-db/checkpoint-hash/tests/cache.rs) put a
FIFO at the path (`missing file` within a 10 s limit, after which `load_or_rebuild` rebuilds once
and saves), invalid UTF-8, and invalid JSON (truncated, a trailing value, an empty object). Each
fails under a model mutation: without the is_file gate the FIFO read blocks until the limit,
bytes with `from_slice` give a JSON error instead of the read_to_string error, and a
deserializer without the end check accepts the trailing value. The function is `#[inline]`, and
the crate's ten release object files are byte-identical with and without it, so the probes that
compile the crate are unchanged. No byte comparison is claimed.

## Results and limitations

- verify.py: 5/5 FDE extents and 61/61 instruction facts. The 342 fact bytes give 2,736 one-bit
  mutants: 2,696 rejected and 40 equivalent (REX.B with a RIP-relative operand 13, REX.X without
  a SIB byte 22, REX.R without a register 4, REX.W on a byte operation 1). 7 templates and the
  String Display entry are checked byte for byte; one caller.
- No progress gate is requested. This settles the reader's control flow and error texts for the
  sidecar, not byte identity of any function.

Review correction (2026-12-17): the first version flipped only bit 0 of each byte (329 rejected,
13 REX.B) but stated that every one-bit change was rejected and that REX.B was the only accepted
change. A review of `41d3a7adec` flipped all 8 bits, and 46 mutants passed. 40 are the equivalent
REX forms counted above. The other 6 turn `ff15` into `ff1d`, the far call `call ptr [rip + disp]`
(ModRM.reg 3), at the slot facts `0x422e758`, `0x422e76e`, `0x422e7dd`, `0x422e82a`, `0x422e8a7`
and `0x422e8ea`. Capstone 5.0.7 gives that far form the near call's id, mnemonic and operand
fields, so the shared slot predicate in the
[restore publication](../RE-009-node115-restore-publication-staging/README.md) checker now also
requires ModRM.reg 2. No binary claim changed: records.json already held the `ff15` bytes.
[validation.txt](validation.txt) shows `checker_controls.py` stopping on the pre-fix predicate, the
pre-fix REX.B-only rule, and a rule that accepts everything.
