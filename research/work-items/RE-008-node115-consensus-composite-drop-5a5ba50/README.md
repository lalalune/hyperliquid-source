# RE-008 node #115 consensus: composite drop `0x5a5ba50` (negative extent, 123 B target)

- Component ID: RE-008 / consensus, issue #3926.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: `90fc72895415a89c37de32bbf4920adbfa7fa8f7`.
- Claim status: **negative reconstruction; static observations, layout inference, and unresolved concrete types are separated below**.
- Scope: exactly one complete `.text` FDE at ELF VA `0x5a5ba50..0x5a5bacb`. No callee, caller body, LSDA byte, data object, or full-node behavior is claimed. The extent was unregistered on the source commit and does not overlap open PR #11527. This packet adds no registration and requests no progress gate.

## Result

The independently written 128-byte `Outer` Rust layout reproduces the target's normal-path field order and direct-call boundaries, but its drop body is **128 B versus the target's 123 B**. The candidate has three unwind landing-pad blocks where the target has two. This is an extent and behavior mismatch, not a match.

| Metric | Result |
| --- | ---: |
| Target FDE | `0x5a5ba50..0x5a5bacb` / 123 B |
| Candidate body | 128 B |
| Extent difference | +5 B |
| Raw common prefix | 8 B (the first relocation field starts at offset 8) |
| Equal positions in the positional 123-byte prefix | 57/123 |
| Relocation-qualified | `false` |

The 57/123 figure compares only `candidate[0:123]` with the target at the same offsets. It excludes the candidate's final five bytes, applies no relocation mask or normalization, and is **not** a whole-candidate or equivalence metric. `target.objdump` and `candidate.objdump` retain both complete bodies.

The normal-path source relocation offsets are the target's `[8, 28, 37, 56]`. The candidate's later relocation offsets are `[89, 98, 110, 118, 124]`; the target's are `[84, 93, 105, 113, 119]`. Every later field is displaced by five bytes, independently confirming the extra landing-pad block. No bytes are hidden to obtain a match.

Target body SHA-256: `1d084d6bfaa708aedb4251530b33dc4b91afcbe4621ba942336566e79ef3fe3c`. Candidate body SHA-256: `a301a8096fbc4db2020987a1a43d6f3e96b58961b6fdc86194e7c09d1c8a1b1d`.

## Reproduce

Working directory: repository root. Analysis platform: Linux x86-64. Compiler: `rustc 1.95.0 (59807616e 2026-04-14)` and Cargo 1.95.0. All crates come from repository paths; Tokio is restricted to `sync`. Builds use an empty Cargo home, `CARGO_NET_OFFLINE=true`, and the committed lockfile. Release options are `lto=thin`, `opt-level=3`, `overflow-checks=true`, and link-time-only `-Wl,--emit-relocs`; the candidate uses `codegen-units=2`.

```sh
python3 -B research/work-items/RE-008-node115-consensus-composite-drop-5a5ba50/rebuild.py --build
python3 -B research/work-items/RE-008-node115-consensus-composite-drop-5a5ba50/rebuild.py
python3 -B -m unittest tests.test_node115_consensus_composite_drop_5a5ba50
```

`--build` performs five offline locked builds: the candidate and four controls. Without `--build`, the script statically rechecks the archived candidate, target identity, exact negative metrics, independent target relocation scan, callers, FDE, control extents, symbol roles, and a corruption control. Neither the target nor candidate is executed.

`offline.log` preserves the first successful five-build run. `rebuild-clean-2.log` preserves a second run after deleting `work/re008-composite-drop-5a5ba50-final`. The two `rebuild-clean-*.sha256` snapshots cover `rebuilt.hex` and `records.json`. From this packet directory, `sha256sum -c MANIFEST.sha256` verifies all archived source and evidence files.

## Static target observations

The target artifact's full SHA-256 is checked before comparison. Addresses are ELF virtual addresses. The single containing FDE is exactly `0x5a5ba50..0x5a5bacb`, with LSDA `0x3e7fe0`; the boundary comes from unwind FDE parsing, not comments or seed membership.

Normal destruction proceeds in this order:

1. Direct call `0x5a3b0b0` with the outer value at `+0`.
2. Decrement the strong count of the `Arc` at `+0x08`; its slow path uses GOT slot `0x64e6eb0`, the same slot as the separately registered sender/`Arc` pair.
3. Direct call `0x5a3aaf0` at outer `+0x20`, the already registered `Links` drop.
4. Tail jump `0x5a56e20` at outer `+0x70`, the already registered sender/`Arc` pair drop.

The target has two landing-pad blocks. One jumps to the pair cleanup; the other performs the `Arc` slow-path conditional, calls `Links`, then calls the pair cleanup and `_Unwind_Resume` at `0x63f0a50`. A final `panic_in_cleanup` call uses GOT slot `0x64df4c0`. The LSDA itself is not decoded or compared, so this packet does not assign each landing pad to a specific source field beyond the observed cleanup order.

The target has nine validated relocation fields at offsets `[8, 28, 37, 56, 84, 93, 105, 113, 119]`. Direct destinations are `0x5a3b0b0`, `0x5a3aaf0` twice, `0x5a56e20` twice, and `_Unwind_Resume`. The `Arc` slot appears twice. Both GOT slots have zero on-disk values and one `R_X86_64_RELATIVE` dynamic relocation each.

Three direct call sites occur in two FDEs: `0x5a35dbe` and `0x5a35f1c` in `0x5a35480`, and `0x5a79306` in `0x5a79040`. The archived consensus closure location map attributes no consensus source lines to either FDE.

## Rust implementation and behavior controls

`Outer` is a compile-time-checked 128-byte `repr(C)` probe with this inferred layout:

- An 8-byte direct-drop placeholder at `+0`.
- `Arc<Y>` at `+0x08`.
- Sixteen no-drop bytes at `+0x10`.
- The 56-byte `Links` layout at `+0x20`.
- Twenty-four no-drop bytes at `+0x58`.
- The 16-byte sender/`Arc` pair at `+0x70`.

The primary candidate wraps the first field in `ManuallyDrop` and gives it a no-inline destructor with an opaque panic edge. This isolates the direct call and forces preservation of the remaining-field unwind cleanup. It is a probe construct, not a recovered node declaration. The first callee `0x5a3b0b0` (482 B) is not reconstructed. The no-drop arrays and the 64-byte message/`AtomicU64` payloads are placeholders; the `Links` and pair field layouts are reused from their MIT-licensed RE-008 packets and copied into this packet so no shared packet is edited.

| Control | Body | Raw equal in positional prefix | Behavioral distinction |
| --- | ---: | ---: | --- |
| Candidate, `codegen-units=2` | 128 B | 57/123 | Three landing-pad blocks |
| `codegen-units=8` | 128 B | 57/123 | Same negative extent |
| `codegen-units=16` | 128 B | 57/123 | Same negative extent |
| `no_unwind` | 103 B | 52/103 | Removes the opaque panic edge and the `Arc` unwind stage |
| `plain_sender` | 175 B | 13/123 | Splits direct `Tx::drop` from inlined channel-`Arc` cleanup |

Every control has an extent mismatch and `relocation_qualified=false`. The archived comparator flips the first candidate byte and checks that the common prefix and raw positional count change. This tests detection only; it is not target evidence.

Two clean builds produced identical `rebuilt.hex` and `records.json` hash snapshots.

## Limitations and next question

Passed: target identity, complete FDE extent, independent target relocation resolution, exact negative candidate/control extents, caller/FDE attribution, deterministic offline builds, and corruption detection. Failed: extent equality, whole-body equality, and relocation-qualified equality. No registry, generated progress gate, or shared implementation file is changed.

Unresolved: the concrete first field and its 482-byte callee, the actual no-drop fields, the source-level composite type, the landing-pad-to-field LSDA mapping, and caller source attribution. The normal-path structural near-match must not be promoted over the five-byte unwind mismatch. This is not a full-node build, runtime validation, or binary-equivalence claim.

Next bounded question: which 8-byte first-field drop implementation preserves one complete direct callee and exactly the target's two cleanup entries without splitting `Tx::drop` and channel-`Arc` cleanup?
