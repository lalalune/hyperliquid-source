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
```

Python 3.12.3 with capstone 5.0.7 and the repository's `elf_index.py` and `fde_extents.py`. It runs in
about one second. The node is never executed and nothing is fetched. [offline.log](offline.log) holds
the run.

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
- Corruption controls (`--self-test`, 5/5 rejected) change one copy of
  `node115-i3922-log-bloom-144f960` each: a source byte outside every field, a field moved by one
  byte, an FDE end shortened by one byte, a symbol given a second destination, and a removed field.
- An earlier version of the checker flagged 14 windows. The cause was the checker, not the windows:
  capstone reports `disp_size` 0 for SSE operands such as `pcmpeqb xmm0, [rip+x]`, and TPOFF32 fields
  are `fs:` displacements. Both are handled in check 4 now.
- A registry-wide check of symbol names across packets is not meaningful. Different harnesses reuse
  crate names and hashes (for example `model`), and some records store truncated or demangled labels.
  Of the 11 cross-window name collisions inside these 34 packets, all are descriptive labels,
  demangled generic names, TLS fields of one symbol at two offsets, or twin instantiations that the
  packets register separately (`0x1d96d90`/`0x2a98b50`, `0x2a97740`/`0x2ac9380`).

## Results and limitations

Metrics: 86/86 windows confirmed (53,654 B, 48,341 B raw-equal, 1,388 fields), 0 divergences, 5/5
controls rejected. `verify.py` also reports how many pinned rows the live registry still carries
unchanged (86/86 at `9ec5f3d02e`).

Limits:

- This checks the committed compiler bytes against the target. It does not show that a packet's
  sources rebuild those bytes. Each packet's own rebuild remains its evidence for that.
- A destination is checked for its class (FDE start, `.plt`, `.got` slot, allocated data), not for
  identity with the rebuilt callee. For example, the eth_call visitor `0x1f82690` passes here, but its
  own README records 15 fields whose rebuilt callees differ from the target's.
- Linear decoding assumes no data inside the FDE. It held for all 86, since each decode ended exactly
  at the FDE end.
- No gate is requested.
