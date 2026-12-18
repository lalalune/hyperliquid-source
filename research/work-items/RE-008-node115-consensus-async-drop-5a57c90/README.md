# RE-008 node #115 consensus: async-drop alternative `0x5a57c90` (negative, 121 B)

- Component ID: RE-008 / consensus probe, issue #3926.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: `450df4700d7b32dcc5b4d789d7b543e415f5f6fa`.
- Claim status: **negative alternative candidate; observation, layout inference, and unresolved probe types are separated below**.
- Scope: exactly one complete `.text` FDE at ELF VA `0x5a57c90..0x5a57d09`. No other function, helper, LSDA byte, caller body, data object, or full-node behavior is claimed. This probe adds no byte-window registration and requests no progress gate.

## Result and pre-existing registration

The independently written Rust probe has the same 121-byte extent and reproduces the observed state dispatch, awaitee offsets, vector cleanup, direct callees, and unwind shape. This candidate is **not a match**:

| Metric | Result |
| --- | ---: |
| Complete target/candidate extent | 121 B |
| Raw equal bytes | 102/121 |
| Relocation fields masked by the comparator | 20 B (5 fields) |
| Non-relocation equal bytes | 98/101 |
| Non-relocation differences | offsets `[10, 56, 111]` |
| Relocation-qualified | `false` |

The differences are semantic layout bytes and are not masked:

- Offset 10: target loads the state byte at outer `+0x48`; this candidate uses `+0x49`.
- Offset 56: target clears the drop flag at outer `+0x49` in normal cleanup; this candidate uses `+0x48`.
- Offset 111: the same target/candidate drop-flag displacement mismatch occurs in unwind cleanup.

This candidate therefore swaps the target's inferred state/drop-flag order. Its `relocation_qualified=false`; it must not be used as a byte-exact or normalized match.

Current `main` already registers this exact extent as `node115-xcopy-5a57c90` in `research/byte-windows/exact-copies.json`, component `transport`, with evidence in `research/work-items/RE-001-node115-exact-copy-registration/strict.json`. That separate record uses source body SHA-256 `0d52d3324df92defd7af1c34107506045ef73c64b0eef7a44e4d552f69f3d316`, reports 101/101 non-relocation bytes equal, and is relocation-qualified. This packet neither replaces nor disputes that stronger pre-existing reconstruction; it documents why this independent consensus-shaped alternative is not equivalent. There is no unchecked-window or new-registration claim.

## Reproduce

Working directory: repository root. Analysis platform: Linux x86-64. Compiler: `rustc 1.95.0 (59807616e 2026-04-14)` and Cargo 1.95.0. The build uses an empty Cargo home, `CARGO_NET_OFFLINE=true`, the committed `Cargo.lock`, and six repository path dependencies/patches (`tikv-jemallocator`, `tikv-jemalloc-sys`, `cc`, `find-msvc-tools`, `shlex`, and `libc`). Release options are `lto=thin`, `opt-level=3`, `overflow-checks=true`, `codegen-units=16`, and link-time-only `-Wl,--emit-relocs`.

```sh
python3 -B research/work-items/RE-008-node115-consensus-async-drop-5a57c90/rebuild.py --build
python3 -B research/work-items/RE-008-node115-consensus-async-drop-5a57c90/rebuild.py
python3 -B -m unittest tests.test_node115_consensus_async_drop_5a57c90
```

`--build` performs four offline locked release builds (candidate plus three controls), then a locked offline `-Zprint-type-sizes` invocation with `RUSTC_BOOTSTRAP=1`. It writes `rebuilt.hex`, `records.json`, `layout.txt`, and `target.objdump`. Without `--build`, the script only statically rereads the target and checks the archived candidate, relocation destinations, FDE, callers, source attribution, and corruption/truncation controls. It does not execute the target or the candidate.

`offline.log` preserves the initial successful build and comparison. `rebuild-clean-1.log` and `rebuild-clean-2.log` preserve two subsequent builds, each started after deleting `work/re008-consensus-async-drop-5a57c90`. The retained `rebuild-clean-1.sha256` and `rebuild-clean-2.sha256` snapshots are byte-identical: both `rebuilt.hex` and `records.json` reproduced exactly. This candidate's body SHA-256 is `dfcf1f527375db1e94f1d50559c52ed9825a0624188a3343f1d16656c37b4915`; the target body SHA-256 is `2cd44acbb165d7bf2159ccfc90062db9d129abb7344b8f48e95abc32b098d0a1`.

From this packet directory, `sha256sum -c MANIFEST.sha256` checks the archived source and evidence files.

## Evidence: static target observations

The target artifact's full SHA-256 is checked before every comparison. Addresses below are ELF virtual addresses, not file offsets. The single containing FDE is exactly `0x5a57c90..0x5a57d09` in `.text`, with LSDA `0x3e7a08`; the FDE extent is not inferred from comments or seed membership. Raw disassembly is in `target.objdump`.

- The state byte is read at outer `+0x48`. State `3` tail-jumps to `0x5a47120` with outer `+0x50`; state `5` calls `0x5a462f0` with outer `+0x88`. Other states skip those awaitee drops.
- State `5` also reads a word at outer `+0x60`, conditionally reads a pointer at `+0x68`, and calls through GOT slot `0x64df4a0` with a zero fourth argument. Normal and unwind paths then clear outer `+0x49`.
- Both target GOT references use slot `0x64df4a0`, whose on-disk value is zero and whose single dynamic relocation is type 8 (`R_X86_64_RELATIVE`) with addend `0x635de30`.
- The direct relocation destinations are `0x5a462f0` at body offset 29, `0x5a47120` at offset 81, and `_Unwind_Resume` at `0x63f0a50` at offset 117. The two GOTPCREL fields are at offsets 50 and 105.
- There are 17 direct call sites in six containing FDEs: `0x59f73d0`, `0x5a60a50`, `0x5a64aa0`, `0x5a6a640`, `0x5a77350`, and `0x5a806f0`. The archived RE-008 consensus closure location map attributes no consensus source lines to any of these six FDEs. The exact call PCs and caller FDEs are machine-readable in `records.json`.

The target analysis is complete for this 121-byte FDE and its direct relocation destinations. It is not a whole-caller, whole-callee, or whole-node analysis.

## Implementation, layout inference, and controls

`src/main.rs` uses an `async move` capture, two `#[inline(never)]` async awaitees, a custom pending/ready yield, a 56-byte `repr(C)` local containing a `Vec<u8>`, and jemalloc as the global allocator. Trait-object destruction forces a standalone `drop_in_place` body; `main` is only a build vehicle and is never run.

The candidate compiler reports these sizes in `layout.txt`:

- Outer future: `0x238` / 568 B, alignment 8.
- First awaitee: `0x1e0` / 480 B, placed at outer `+0x50` in its suspended variant.
- Second awaitee: `0x1b0` / 432 B, placed at outer `+0x88` in its suspended variant.
- `Local`: 56 B; its vector length/pointer accesses reproduce the target's `+0x60`/`+0x68` cleanup shape.

These sizes and field placements explain the target's observed displacement arithmetic and this candidate's near-match. They are layout inferences, not recovered node type declarations. In particular, the four `Arc<u64>` values and padding arrays in each awaitee, the 72-byte `[u64; 9]` capture, and `Local` are size/alignment placeholders. This probe does not resolve the concrete capture, awaitee, vector element, allocator-call, or caller types.

The GOT-relocation source symbol is `_rjem_sdallocx`; the target slot/addend facts above are observed, while naming the target callee as jemalloc deallocation remains an inference based on this candidate and the cleanup calling pattern. Neither direct awaitee callee is reconstructed by this packet.

Three compiled negative controls isolate structural alternatives:

| Control | Drop body length | Same extent? |
| --- | ---: | --- |
| Simple `Vec` without the 56-byte `repr(C)` local | 118 B | No |
| Byte-aligned 72-byte capture | 120 B | No |
| `async fn` argument instead of one `async move` capture | 145 B | No |

No control is relocation-qualified. The comparator's one-byte corruption control adds a fourth non-relocation difference, and its truncated-body control is rejected. These controls test the comparison path; they are not evidence of target equivalence.

## Results, limitations, and next question

Passed: target identity, complete FDE extent, archived candidate hash, exact negative metrics, relocation destinations, caller/FDE attribution, two clean deterministic rebuilds, and comparator corruption/truncation controls. Failed for this candidate: raw equality and relocation-qualified equality. No generated catalogue, registry, or progress file is changed. The focused regression separately checks that the pre-existing transport exact-copy record remains relocation-qualified and does not reference this negative candidate.

There is no remaining byte-window registration gap for this extent: the pre-existing transport exact copy already covers it. Remaining limitations of this alternative probe are its unresolved concrete types, the swapped state/drop-flag layout cause, unexamined awaitee bodies, inferred target GOT callee identity, and absent source-level caller attribution. The LSDA and all bytes outside this FDE are excluded. This is not a full node build, runtime validation, or binary-equivalence claim.

Next bounded question: which of the six unmapped caller FDEs construct the already-registered transport future, and can existing RE-012 source evidence attribute them without duplicating the byte-window claim?
