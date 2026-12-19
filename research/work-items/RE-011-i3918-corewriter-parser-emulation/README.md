# RE-011: node #115 CoreWriter RawAction parser `0x38bf120`, interpreted for every action id

- Component ID: `evm` (issue #3918, item "Run the parser `0x38bf120` in the interpreter for every action id from 1 to 17, including the refused id 14").
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: repository `origin/main` at submission; no reference source is copied.
- Claim status: observation (interpreted outcomes of the target instruction bytes, cited instructions) plus
  inference (that the stubbed callees behave as modelled; the meaning of the element tag is not claimed).
- Scope included: the parser `0x38bf120..0x38c044c` (one FDE) and everything it reaches as real code: the
  ABI `bytes` decoder `0x392c7a0`, the disabled-action `BTreeSet<(u8, u64)>` search `0x35be2f0`, all 16 action
  decoders `0x38d3490..0x38d7ba0`, word helpers `0x3897200`/`0x3897760`, `const-hex` `0x4592620`, the
  `format_scaled_1e5` helper `0x38c0450` with `core::fmt`, `0x37be1f0` and the output `Vec::push` `0x3913e20`.
- Scope excluded (stubbed): jemalloc allocate/reallocate/free, `memcpy`/`memset`, the `Bytes` vtable drop, the
  three user-address checks after an action is built (`*0x64e7a30` at `0x38c01ea`, `0x46dc450`, `0x3cb1c20`,
  all set to "pass"), the built-action drop `0x38f74f0` (never reached by the cases), and `std_detect`
  `0x5cadd50` (returns "no optional CPU feature", so `const-hex` takes its portable path). What happens to the
  pushed element afterwards is out of scope. No byte window is added and no gate changes.

## Reproduce

Run from the repository root; Python 3 standard library plus `tools/x86_115.py`, `tools/elf_index.py`,
`tools/fde_extents.py`. The binary is never executed; its bytes are interpreted.

```sh
python3 tools/artifacts.py verify
(cd research/work-items/RE-011-i3918-corewriter-parser-emulation && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-i3918-corewriter-parser-emulation/emulate.py     # recompute and compare with cases.tsv
(cd src/evm && cargo +1.95.0 test --offline --locked --test core_writer_parser_115)
```

`emulate.py --write` regenerates `cases.tsv` (560 rows, about 45 s). Without `--write` it fails when a fresh
interpretation differs from the committed table, when any case halts, or when a mutation control is not
detected. `offline.log` holds the commands and their output.

### Interpreter blocker and fix

`tools/x86_115.py` could not decode instructions in the reached code (blocker for this task): `shufps`
(`0x389777d`), `psrlw`/`psllw` imm (`0x389727c`, `0x3897781`), `packuswb` (`0x389729d`), register-to-register
`movss` (`0x38d42ae`), `punpcklwd` (`0x38d430b`), `punpckhqdq` (`0x38d4336`), `pslldq` imm (`0x38d4b7d`),
`movmskps` (`0x38d56a2`), `pcmpgtd` (`0x38d4633`), `psrld` imm (`0x38d4637`) and `pinsrw` (`0x38d462d`). The
change adds only these encodings and their lane semantics; existing behaviour is unchanged.

## Evidence

Input layout (observed in the parser prologue): `rdi` is the log (`topics` Vec at `+0x08/+0x10`, data `Bytes`
at `+0x18..+0x30`, emitter at `+0x38`), `rsi` the context (`+0x28`, `+0x38`, `+0x40`, byte `+0x58`), `rdx` the
output (Vec of 0x128-byte elements at `+0x18`), `rcx` the disabled set (root, height), `r8` 32 bytes copied
into the element at `+0x104`. Topic 0 must equal the 32 bytes at `.rodata` `0x456520`+`0x453180`; the emitter
must be `0x33…33` (`0x453800`, `0x452100`); exactly two topics; the user address is topic 1 bytes 12..32.

Outcomes (from `cases.tsv`): `pushed` = one element appended; `reject` = path through `0x38c0323`;
`reject-length` = path through `0x38c0332` (length 0, 1..3, above 1000); `returned` = left without either.

| Rule | Cases | Observed |
| --- | --- | --- |
| frame header, version, action id 0/14/18/0x100/0x10001/0xffffff | 18 | as `parse_core_writer_frame`; 14 and >17 refused |
| length 0, 1..3, 4, 1000, 1001 | 7 | `reject-length` for 0..3 and 1001; 1000 accepted |
| disabled set (6 sets, incl. `(2,4)` with version 2) | 6 | refused only on an exact `(version, id)` key (search call `0x38bf4f5` precedes the version test `0x38bf508`) |
| short, trailing, padding, bool 2/0xff per action | 200+ | as `split_core_writer_payload`; bools accept any nonzero last byte |
| action 9 `(address,string)` | 9 | as `decode_core_writer_action9` |
| not a RawAction log (1 or 3 topics, emitter, topic 0, data not ABI `bytes`) | 5 | `returned`, nothing pushed |

New value rules applied after decoding (not in the Rust model before this packet):

- Action 1 words 2 and 3, and action 10 word 1: refused at or above `0x0ccccccccccccccc`
  (`movabs` at `0x38bf557`, `cmp` `0x38bf569`/`0x38bf57a`; `0x38bfd49`/`0x38bfd53`). `0x0ccccccccccccccb` passes.
- Action 1 word 5, action 8 word 1, action 16 word 1: only 1, 2, 3 pass (`dec; cmp 2; ja` at `0x38bf58c`
  for action 1, `cmp 1/2/3` at `0x38bfb48..0x38bfb5d` for action 8, `0x38bfbbd` for action 16). Action 15 word 0:
  0..3 pass (`cmp ecx, 4; jae` at `0x38bf68e`).
- Action 17 `(uint8 kind, uint32 first, uint32 second, uint64 amount)` (jump table `0x79e384` on kind at
  `0x38bffbe`): kind 0 needs `first == 0` and `amount != 0`; kind 1 needs `first == 0`; kind 2 needs
  `second == 0`; kind 3 needs `amount != 0`; kind >= 4 refused. A nonzero amount is formatted by `0x38c0450`.
- The first byte of the pushed element is constant per action id: 1:94 2:b2 3:a8 4:c4 5:c3 6:bf 7:c1 8:c9
  9:87 10:89 11:8a 12:cc 13:cd 15:be 16:d3 17:d5 (observation only; its type is not claimed here).

Mutation controls (each patches one target byte and must change exactly the listed outcomes):
`0x38bf50b` 1->2 (version immediate), `0x38bf518` 0x10->0x0f (action id bound), `0x38bfd4b` 0xcc->0xcd
(action 10 scaled bound). All three are detected.

## Implementation and comparison

`src/evm/src/system.rs` gains `CORE_WRITER_SCALED_U64_BOUND` and `core_writer_action_values_admitted`.
`src/evm/tests/core_writer_parser_115.rs` reads `cases.tsv` and requires, for all 555 RawAction rows, that
`parse_core_writer_frame` + `split_core_writer_payload`/`decode_core_writer_action9` +
`core_writer_action_values_admitted` predict the interpreted outcome class, plus the per-action tag table.
Before the value rules, the Rust rules accepted 186 rows that the target refuses.

## Results and limitations

- 560 cases, 0 halts, 286 pushed; Rust rules agree on 555 of 555 RawAction rows; 5 non-RawAction rows return.
- Not established: what the three stubbed user-address checks do, the layout or meaning of the pushed element
  beyond its first byte, and the semantics behind each value rule (only the admission boundary is shown).
- No byte identity is claimed; `0x38bf120` and `0x38bee80` remain uncompared. No gate change is requested.

Next question: decode the pushed 0x128-byte element per action id (field offsets from the stores after each
decoder) and tie the tag bytes to the L1 action enum of `action-wire`.
