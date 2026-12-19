# RE-011 #3922: re-derive the 86 evm-rpc windows landed on 2026-12-18 from #115 bytes

- Component ID: `evm-rpc` (RE-011, issue #3922), validation of registered byte windows.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: registry at `9ec5f3d02e` compared with `6bc3e49351` (the last main
  commit before 2026-12-18 05:00Z). [windows.json](windows.json) copies the 86 registry rows and the
  re-derived counts.
- Claim status: observation for every check below, made from target bytes and the committed compiler
  bytes. The packets' own sources, rebuilds and verifiers are not used or rerun.
- Scope included: every node115 window with component `evm-rpc` that is new at `9ec5f3d02e`, over the
  index inline windows and all listed shards. That is 86 windows from 34 packets, mostly from the
  maintainer's Codex sessions; one (`0x2d087e0`) is this lane's own. Scope excluded: rebuilding any
  source, the identity of callee bodies, data windows, gate flags.

## Reproduce

```sh
p=research/work-items/RE-011-i3922-landed-window-revalidation
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --self-test
python3 -B "$p/mutants.py"
```

Python 3.12.3 with capstone 5.0.7 and the repository's `elf_index.py` and `fde_extents.py`. `verify.py`
runs in about two seconds and `mutants.py` in under a minute. The node is never executed and nothing
is fetched. [offline.log](offline.log) holds the runs.

## Evidence

`verify.py` does not call `tools/byte_progress.compare` or any packet's verifier. It decodes the
target with capstone and checks each pinned row:

1. The target body and source body digests match the row.
2. `[start, end)` is exactly one `.eh_frame` FDE, and a linear decode from `start` ends at `end`.
3. Source and target bytes are equal outside the masked fields. A field is the four bytes at a
   recorded offset. Extra bytes are masked only for a named linker relaxation, and only after their
   byte rule holds: `mov`->`lea` (8B->8D), `call [rip]`->`addr32 call` (FF 15->67 E8), or the
   initial-exec to local-exec TLS load (`REX.W 8B /r [rip]` -> `REX.W C7 /0`, REX.R moved to REX.B).
4. Every field is the rel32 or disp32 of a target instruction: a rip-relative operand, an `fs:`
   displacement for TPOFF32, or the imm32 of a relaxed TLS load.
5. Every destination resolves inside the image. A non-relaxed GOT field reaches a `.got` slot that has
   a RELATIVE or import relocation in `.rela.dyn`. A direct call or jump reaches an FDE start or `.plt`.
6. Within one window, a linker symbol (mangled Rust or C name) never resolves to two destinations.
   Descriptive labels such as `location` or `task table` are skipped.

| Packet | Windows | Bytes | Raw equal | Fields |
| --- | ---: | ---: | ---: | ---: |
| RE-011-i3922-paired-request-polls | 4 | 10,417 | 9,451 | 259 |
| RE-011-i3922-eth-call-visitor | 1 | 6,175 | 5,683 | 130 |
| RE-011-i3922-task-release | 8 | 5,130 | 4,276 | 209 |
| RE-011-i3922-call-request-poll | 1 | 4,518 | 4,163 | 96 |
| RE-011-i3922-receipt-projection | 5 | 3,196 | 2,860 | 87 |
| RE-011-i3922-evm-rpc-log-bloom-filters | 5 | 2,953 | 2,814 | 36 |
| RE-011-i3922-simulation-gas | 2 | 2,434 | 2,371 | 16 |
| RE-011-i3922-simulation-spawn | 3 | 2,235 | 1,975 | 65 |
| RE-011-i3922-input-drops | 7 | 2,190 | 2,022 | 44 |
| RE-011-i3922-router-captures | 7 | 1,395 | 1,137 | 67 |
| 24 other packets | 43 | 13,011 | 11,589 | 379 |
| Total | 86 | 53,654 | 48,341 | 1,388 |

The other packets are lookup-drop, call-cancellation, call-result, server-release, simulation-context,
fee-range-drop, RE-002-i11388-receipt-assembler, outer-cancel, receipt-collector, task-stages,
simulation-joins, task-consumption, fee-fork-lookup, estimate-worker, simulation-unwind,
unstarted-call, box-factories, block-override-drop, permit-cancellation,
RE-001-node115-exact-copy-registration, permit-timeout-drop, list-unwind, limiter-tracker and
RE-002-node115-core-drop-forward-thunks. Per-window counts are in [windows.json](windows.json).

## Implementation and comparison

No Rust is changed. The comparison is the independent checker above, run on the pinned rows.

- All 86 rows pass all six checks. Each window is exactly one FDE, with 0 differences outside
  5,579 masked bytes (1,388 four-byte fields and 27 relaxation opcode bytes).
- 1,000 destinations are FDE starts, and 88 are imports through GOT slots. Calls to `.plt` are the
  `_Unwind_Resume` stub `0x63f0a50`, which has no FDE.
- No window is raw-identical: every one depends on its relocation fields.
- Corruption controls (`--self-test`, 17/17). Each changes one copy of a pinned row and must be
  rejected by the check it targets; the message is matched. Most use
  `node115-i3922-log-bloom-144f960`. A field-specific control takes the first row with such a field:
  `0x2b1a8a0` for an `fs:` TPOFF32 field, `0x2a965b0` for an IE->LE load, and `0x1452780` for a
  direct call. The controls are: wrong target or source digest, an FDE end one byte short with
  matching digests, an FDE that ends inside the last instruction (added to a copy of the FDE table),
  kind 1 on a field, a duplicated field, a field moved by one byte, TPOFF32 on a rip operand, PC32
  on an `fs:` operand, REX.R flipped in the source of an IE->LE load, a GOT field aimed at `.text` or
  at the TPOFF64 slot `0x64ed818` (no RELATIVE or import relocation), a data field aimed at address
  0, a direct call aimed at `start+1`, a symbol given a second destination, a source byte flipped
  outside every field, and a removed field. No row uses the `mov`->`lea` or `call` relaxation, so
  those two byte rules are not exercised and have no control.
- `mutants.py` disables 16 checks of `window()` and `relaxation_mask()` in turn (the `check(...)`
  call becomes a bare tuple) and also flips the addend sign. Each mutant must make
  `verify.py --self-test` fail. All 17 are killed. Not mutated: the "fully masked" check, which
  check 4 implies, and the two unexercised relaxation rules.
- Review finding (`17af557173`): the first self-test had five controls. Its FDE-end control kept the
  old source digest, so the source-digest check rejected it before the FDE check ran. With the same
  `mutants.py`, 13 of the 17 mutants survived that self-test, including the FDE extent, decode end,
  IE->LE rule, call destination and GOT slot checks. The data results are unchanged.
- An earlier version of the checker flagged 14 windows. The cause was the checker, not the windows:
  capstone reports `disp_size` 0 for SSE operands such as `pcmpeqb xmm0, [rip+x]`, and TPOFF32 fields
  are `fs:` displacements. Both are handled in check 4 now.
- A registry-wide check of symbol names across packets is not meaningful. Different harnesses reuse
  crate names and hashes (for example `model`), and some records store truncated or demangled labels.
  Of the 11 cross-window name collisions inside these 34 packets, all are descriptive labels,
  demangled generic names, TLS fields of one symbol at two offsets, or twin instantiations that the
  packets register separately (`0x1d96d90`/`0x2a98b50`, `0x2a97740`/`0x2ac9380`).

## Results and limitations

Metrics: 86/86 windows confirmed (53,654 B, 48,341 B raw-equal, 1,388 fields), 0 divergences, 17/17
controls rejected by their own checks, 17/17 mutants killed. `verify.py` also reports how many pinned
rows the live registry still carries unchanged. That was 86/86 at `9ec5f3d02e` and 85/86 at
`5894a10617`. The changed row is `node115-xcopy-29f2cc0`: `c80cb17e9c` (RE-001 exact-copy rerun) moved
its source to `placed-strict.bin` at offset 595,711. The target extent and digest are unchanged, and
the pinned row still passes against its pinned source.

Limits:

- This checks the committed compiler bytes against the target. It does not show that a packet's
  sources rebuild those bytes. Each packet's own rebuild remains its evidence for that.
- A destination is checked for its class (FDE start, `.plt`, `.got` slot, allocated data), not for
  identity with the rebuilt callee. For example, the eth_call visitor `0x1f82690` passes here, but its
  own README records 15 fields whose rebuilt callees differ from the target's.
- Linear decoding assumes no data inside the FDE. It held for all 86, since each decode ended exactly
  at the FDE end.
- No gate is requested.
