# RE-010 #3925: creation result footprint below the retained creator

- Component: vaults; creation-path ownership only.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Initial base: `1adeb7f9141e8f00ffc700769619bc631a1c700f`; replayed after
  fast-forward to `63ef0c9e6132b700069bcbc9e94d102f6a56264d`. New work is MIT.
- Status: observed instructions, FDEs, relocations and normal CFG; conditional
  inference about noninterference. No authorization, signer or rollback claim.
- Scope: all normal-return result-pointer uses in constructor
  `0x44ae320..0x44ae805`, and its result destination at three established callers.

## Gap closed

The [creation ledger packet](../RE-010-node115-vault-create-ledger-event/README.md)
explicitly leaves writes through addresses below its first-user slot unchecked.
Its next question starts with `Vault::new`'s result, estimates direct writes end
at `+0x30`, and leaves the copy slot's identity conditional. This packet resolves
that specific output channel on **both success and every syntactic normal-error
path**, rather than assuming the result fits below the retained identity.

The estimate needs correction: seven 16-byte stores at `0x44ae629..0x44ae641`
write result `[0x10,0x80)` on the transfer-error path. The normal output envelope
is still `[0,0xc0)`: the success copy at `0x44ae7d5` writes 0xb8 bytes at output
+8, and `0x44ae7db` writes the zero tag at +0. Slot `0x64df508` is independently
bound to dynamic symbol `memcpy` by its GLOB_DAT relocation; constructor slot
`0x64e7b90` is RELATIVE to `0x44ae320`.

The [pair-clone packet](../RE-010-node115-pair-clone-handlers/README.md) already
maps the alternate creation adapters; the [constructor unwind packet](../RE-001-node115-vault-constructor-unwind-owner/README.md)
already owns exceptional cleanup. Neither is repeated as a new finding. The
catalogue identifies vaults as #115 permissions/accounting; seed-candidates.json
contains no inferred address seeds. No inventory or literal analysis changed.

## Evidence

All addresses are linked ELF VAs; no assumed analysis rebase. `observations.json`
contains compact original instruction bytes, CFG branches, FDE ranges, result
stores, call sites, relocation identities and checker/parser hashes. The checker
reads the authenticated ELF and actual FDE records, completely decodes the
1,253-byte constructor (239 instructions) and each caller's FDE, then explores
normal control flow (233 constructor instructions). Calls have a normal-return
edge; exceptions and nonreturning calls are not simulated. Both conditional
successors are considered, making this a conservative syntactic path analysis.

The checker tracks the result pointer retained in RBX, rejects other normal-path
changes/escapes, and accumulates store-byte sets through every branch to `ret`.
It identifies 24 direct store instructions and exactly five return footprints:

| Result tag | Bytes written, half-open output offsets |
|---|---|
| 0 | `[0,0xc0)` |
| 1 | `[0,8)`, `[0x10,0x12)` |
| 1 | preceding small error plus `[0x18,0x20)` |
| 1 | preceding small error plus `[0x28,0x30)` |
| 1 | `[0,8)`, `[0x10,0x80)` |

These are **written bytes**, not initialized-object layouts. In particular,
error `[8,0x10)` and unused payload bytes are not claimed initialized.

Caller frame coordinates below are relative to RSP **before** its two stack
argument pushes. Each result LEA precedes those pushes, and RDI is unchanged
through the indirect call. The creator stores are freshly checked in the ELF;
their meaning/provenance from closure +0x68 remains the predecessor's result.

| Call | Result envelope | Retained 20-byte creator | Gap |
|---|---|---|---|
| `0x559b1b4` | `[0x140,0x200)` | `[0x210,0x224)` | 16 B |
| `0x559eea4` | `[0x100,0x1c0)` | `[0x210,0x224)` | 80 B |
| `0x2c3dc3e` | `[0xb0,0x170)` | `[0x1e0,0x1f4)` | 112 B |

Thus the constructor's result channel cannot overwrite those retained bytes
under the assumptions below. This removes the constructor-result entry from
the predecessor's unchecked-below-slot list for each of the three bodies.
It does not remove other calls or other arguments of this call from that list.

## Reproduce and controls

From the repository root, with Python 3.12.3 and Capstone 5.0.7 (recorded run):

```sh
p=research/work-items/RE-010-i3925-vaults-ownership-result-footprint
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`--write` refreshes observations; ordinary replay must equal the saved result.
The checker uses only ELF/FDE helpers from tools/x86_115.py; it does not use its
interpreter. No native target instructions execute. There is no Rust build,
byte-match claim, normalization mask, or implementation comparison.

Eleven in-memory byte controls are rejected independently of the whole-file
hash: output register, error extent, error field moved into padding, copy
start/length/import slot, three caller result bases, constructor call slot and
retained creator store. Six interval controls test adjacency and one-byte overlap
for each caller. Original bytes are never modified on disk. `offline.log` is the
focused replay result. `validation.log` records repository checks and fetch status.

## Assumptions and remaining gaps

SysV callees preserve RBX; imported `memcpy` obeys its specified destination
extent; valid input-owned buffers, shared context and callee stack objects do
not alias the caller's retained creator slot. The constructor does not pass its
result pointer to its transfer/drop/deallocator helpers. However their other
pointers and memory effects are **not** proven here. The result-pointer return
in RAX is followed by the original epilogue. Exceptional landings are excluded
and remain covered separately by the predecessor.

This is a complete footprint check for one normal output channel, not all
writes reachable from creation, all authorization checks, full transaction
ownership, callee identity or whole-node equivalence. No gate change is requested.
Next question: bound writes through the other below-slot helper arguments,
especially the lookup/result buffers reused after `Vault::new` returns.
