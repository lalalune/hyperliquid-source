# RE-001 #11389 #3929: bridge quorum NoVoter failure adapters

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: bridge, by registered caller allocation. These are shared core-style
failure adapters, not evidence of exclusive bridge ownership or recovered
private quorum types. Base and non-overlap check are in `selection.json`.
All changes are confined to this new packet. No existing source, pin, catalogue,
coverage registry, progress gate or earlier packet was modified.

## New bounded result

The registered 276-byte quorum-check copies at `0x238d3e0` and `0x5135b30`
retain a differing callee at displacement offset 255. This packet follows those
edges to previously unregistered complete 19-byte functions and independently
reconstructs their literal-to-nonreturning-helper adapters in MIT Rust.
The prior 0x44e1bb0 tagged cleanup is not repeated. Its nested helper
0x3934540 was investigated but excluded because it already has a complete
registered sysroot match. The focused registry records actually used here are
saved in `selected-records.json`; the replay verifies their target body hashes.
No mutable whole-registry hash or historical Git object is required.

All addresses are ELF virtual addresses:

| Caller | Complete adapter range | Literal | Raw equal | Placed equal |
| --- | --- | --- | ---: | ---: |
| `0x238d3e0` | `[0x1c62800,0x1c62813)` | `0x5cd6d0` | 11/19 | 19/19 |
| `0x5135b30` | `[0x4c373f0,0x4c37403)` | `0x913360` | 11/19 | 19/19 |

Both literals contain exactly 75 bytes:

```text
attempted to instantiate uninhabited type `l1::hard_quorum_policy::NoVoter`
```

Each adapter pushes one stack word for call alignment, loads the string address
into RDI and its length into ESI, then makes an indirect call through
`0x64e1f18`. The actual unique R_X86_64_RELATIVE relocation at that GOT slot
resolves to `0x1680c90`. The focused existing record identifies that complete
callee as rustc 1.95.0 `core::panicking::panic_nounwind`; its body hash is checked.
The two adapters have no return instruction and their FDEs end immediately after
the non-returning call. Full source symbol/section and source FDE lengths are
also checked, in addition to target FDE records and incoming direct-call edges.
`adapters.asm` contains complete bounded target disassemblies.

The original candidate's callee `0x34affe0` is retained as a negative result:
it sends the **71-byte** diagnostic naming `hard_quorum_policy::NoVoter`, without
`l1::`. Its caller at `0x37c9b00`, full adapter bytes and actual literal are
checked. This candidate is deliberately rejected; identical instruction shape
does not close diagnostic identity. The caller records remain unchanged.

## Independent implementation and raw comparison

`adapter.rs` expresses an independently authored function passing the exact
string to an opaque imported Rust-ABI non-returning function. No copied inferred
source, inline assembly, target byte transplantation or executable target code
is involved. The adapter is compiled to an object, never linked or executed.
It does not attempt to instantiate the unavailable private NoVoter type.

Build: installed `rustc +1.95.0 --edition=2021 --crate-type=lib --emit=obj
-C opt-level=3 adapter.rs -o adapter.o`. No Cargo dependencies or network.
The compiler identity is checked; `versions.txt` records actual tools.
Two independent builds must agree in body, literal and relocation records.

The only placed operands come from genuine compiler ELF relocations:
R_X86_64_PC32 at offset 4 binds the exact diagnostic, and R_X86_64_GOTPCREL at
offset 15 binds the observed callee slot; both have addend -4. Applying
`destination + addend - (function_start + offset)` produces all 19 target bytes.
No bytes are masked in the final comparison. The bindings are static observations,
not blind predictions of link addresses or proof of original build flags.
`results.json` preserves the raw source and target hex, equal-byte counts,
relocations, destinations, full target digest and exact target FDE metadata.

## Reproduce and controls

From repository root:

```sh
python3 -B research/work-items/RE-001-i11389-r6w30-bridge-no-voter/replay.py
(cd research/work-items/RE-001-i11389-r6w30-bridge-no-voter && sha256sum -c MANIFEST.sha256)
```

Python 3, pyelftools, installed rustc 1.95.0 and the authenticated target file
are required. The replay checks the full artifact hash before any interpretation,
plus exact focused input expectations and pinned FDE/ELF parser sources. It uses
only this packet, `tools/fde_extents.py`, `tools/elf_index.py`, and the target.
Temporary compiler objects stay under the packet and are deleted automatically.
No prior packet objects, Cargo cache paths, absolute machine paths, historical
commits, network or captured execution are required.

265 rejection controls cover every target adapter byte (including displacement
bytes), every non-relocation compiler byte, both shorter/longer body extents,
every diagnostic byte plus truncation/extension, shifted data/GOT destinations,
missing/changed compiler relocations, changed GOT bindings,
and caller opcode/rel32 changes, truncation, extension and interior destinations.
The distinct original 71-byte diagnostic remains rejected. These are structural
comparison controls; no target behavioral execution is claimed.

`isolated-replays.json` records two successful runs from different absolute roots
(one with an extra directory level). Each root contained only this packet, the
two pinned parser files and a copy of #115. Each performed two fresh Rust builds
and all 265 controls, reproducing `results.json` exactly. Root replay likewise
must reproduce the saved result, not silently rewrite it.

## Validation and limitations

- Initial `make doctor verify`: passed before edits; analysis ready, exact rebuild
  not ready; optional Ghidra and rustc 1.94.1 absent. Final logs are included.
- Focused `python3 -B -m unittest -v tests/test_bridge_i3917_relocations_wave1_115.py`:
  2 passed; `focused-tests.log` (includes existing relocation rebuild checks).
- Isolated replays: passed; `isolated-replays.json`.
- `make doctor verify` and `make reproduce`: passed; `doctor-verify.log` and
  `reproduce.log`. Root replay: passed; `replay-root.log`. Packet manifest and
  `git diff --check`: passed before commit.
- No unsharded full test run; broad coordinator validation remains separate.

This closes two complete adapter comparisons and identifies the exact reason
for these differing quorum-check failure edges. It does not prove the original
private enum/type identity, the full caller semantics, all other caller
references, unwind metadata equivalence, the imported panic implementation's
recursive closure, original build provenance or whole-node equivalence.
The Rust import is an explicit ABI boundary, not a reconstructed panic runtime.
No global coverage credit or milestone change is requested. Next: resolve the
remaining quorum-check references and their concrete type/layout constraints,
retaining this diagnostic mismatch in any caller identity claim.
