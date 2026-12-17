# RE-010 #3925: connect split cleanup copies to destructor field ownership

Component: vaults, creation ownership. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `d448906aa8ddf1433cf75a57e8d4757c278f0a54`. New material is MIT.
Static inspection only; neither captured code nor compiled probes execute.

## Distinct gap and preserved result

The coordinator snapshot lacks the previous worker packet from `e4244ed093`.
This packet first restores its replayability in a new directory, preserving
`prior-observations.json`, `prior-offline.log`, `prior-README.md` and
`exploration.json` byte-for-byte. The Rust source, manifests and split comparator
(`split.py`, formerly `replay.py`) are unchanged. Only the three local input-path
keys in the active observations are relocated. Two fresh builds pass against
the old observations: **no compiler, body, operand, LSDA or source-hash drift**.
These 4,117 bytes and 4,037 controls are prior work, not new coverage.

The new result is a field-level connection from all seven split cleanup edges
to both real destructor bodies used by the lower vacant-entry creation path.
`RE-010-i3925-vaults-ownership-vacant-entry-lower` leaves those cleanup effects
open. `RE-008-alt-vault-oracle-meta` already compares the destructor bodies to
Rust Vault drop glue; no new Rust body recovery is claimed for those twins.
This packet adds argument provenance, exact field reads and explicit writes,
resolved twin identity, and the exception edge that preserves the value base.
It does not merely rename those previous comparisons.

The catalogue has no inferred seeds. Original `.eh_frame` records supply all
bounds. Existing ownership packets, the byte registry and relevant Vault source
were inspected. No shared registry or gate changes are requested.

## New binary observations

Coordinates are linked ELF virtual addresses; file offsets, FDE records,
compact raw instructions, CFG edges and body digests are in
`cleanup-observations.json`. Both full FDEs decode into 70 instructions:

- `0x1c5b680..0x1c5b78d` (269 bytes).
- `0x26ade80..0x26adf8d` (269 bytes).

The bodies agree after resolving their eight call operands and expressing local
branch destinations relative to their respective starts. Every external target
or GOT slot must agree exactly; no call identity is masked. This is a target-to-
target structural comparison, not independent Rust identity credit.

The split `0x1caf870..0x1cb0885` calls the first destructor at:

| Call | RDI relative to split frame RSP |
| --- | ---: |
| `0x1cb07ba` | `+0xd8` |
| `0x1cb07da` | `+0x268` |
| `0x1cb07f5` | `+0xc0` |
| `0x1cb0812` | `+0x268` |
| `0x1cb0832` | `+0x268` |
| `0x1cb084f` | `+0xd8` |
| `0x1cb086c` | `+0x1b0` |

Each immediate predecessor is the checked LEA. Every 184-byte value interval
fits inside the split's 0x488-byte local frame. They are path-dependent copies;
overlap between these intervals does not establish double destruction.

Each destructor has **11 explicit input-field reads** (including the exceptional
re-read of the tag), ending at offset **0x60**, and **nine explicit stores**, all
to its own 0x68-byte stack frame. Input RBX is retained until its final normal
field read, then reused as a local result pointer. The exceptional landing
retains input RBX from the earlier map-drop call; it is not the later local
result pointer. There are no explicit writes through the input object pointer.

The checked field disposal schedule is:

1. Nonzero qwords at `+0x20` and `+0x38` cause separate calls through slot
   `0x64df4a0`, passing pointers loaded at `+0x28` and `+0x40`, respectively.
   RDX is zero. These are compatible with the two String allocations in the
   existing Rust Vault probe; that source naming is an inference here.
2. The word at `+0x50` selects map storage. `neg` overflow detects exactly
   `0x8000000000000000`: that path passes **the address** `value+0x58` to
   `0x247c0f0`. Zero skips disposal. Other nonzero words pass **the loaded
   pointer** at `+0x58` and size `word*72` (machine-width arithmetic) to the
   same disposal slot. Valid Rust allocation sizes remain an assumption.
3. Unsigned tags below 2 skip relationship cleanup. Otherwise the root, height
   and count at `+8,+0x10,+0x18` form private iterator storage. `0x2447f90`
   receives only local result/state addresses and is called until its local
   result word is zero. This does not validate arbitrary invalid enum tags.
4. The LSDA sends exceptions from the map-drop call (relative range
   `[0x44,0x49)`) to landing `+0xeb`. There the tag is read again and, when
   at least 2, **the address** `value+8` is passed to `0x246e3a0`, followed
   by `_Unwind_Resume`. An exception during this cleanup reaches `+0x107`.

Thus these complete destructor bodies do not directly read or overwrite the
20-byte vault/leader identity fields at `+0x8c` and `+0xa0` from the prior Vault
layout. This closes a **direct field-access channel**, not transitive heap
noninterference: owned pointers loaded from the value still reach callees.
The deallocation slot resolves to `0x635de30`; its implementation, both tree
helpers, iterator internals and unwind runtime are not proved here.

## Reproduce and controls

From repository root, with cached dependencies, Python/Capstone and Rust 1.95:

```sh
python3 -B research/work-items/RE-010-i3925-vaults-ownership-split-cleanup/replay.py
(cd research/work-items/RE-010-i3925-vaults-ownership-split-cleanup && sha256sum -c MANIFEST.sha256)
```

No arguments, network or target execution. Builds use `--offline --locked
--jobs 2`, ThinLTO, overflow checks and saved object relocations. Temporary build
output goes to ignored `work/`. Ordinary replay never rewrites evidence.
`split.py --record` and `cleanup.py --record` are explicit authoring operations.
The new cleanup check can be replayed alone with `python3 -B .../cleanup.py`.

The original authenticated target is the positive control. **578 new independent
in-memory negative controls** cover every destructor byte (538), both extent
boundaries of both FDEs (4), all seven pointer setups and destinations (14), and
22 LSDA header/call-table bytes. They are rejected by structural, operand,
field-access or twin-comparison checks without using the whole-file digest to
reject mutations. No target file is patched. The new analysis is static CFG,
operand and exception-table checking; it is not execution or a simulated
behavioral test suite. The preserved Rust comparison adds its previous 4,037
controls without claiming them as new.

## Verification and remaining gaps

Exact commands/results and versions are retained in `offline.log`. Repository
checks are `make doctor verify`, `make reproduce`, final `make verify`, manifest
verification and `git diff --check`. Full suite/catalogue are coordinator-owned.
No existing packet, source, generated registry or gate is edited.

Assumptions: valid owned values, SysV calling convention, correctly implemented
external helpers and no asynchronous modification. Source field names remain
inferred. No proof that heap allocations cannot alias the creation caller,
no execution of corrupt Rust values, no full destructor/helper closure, no
signer authorization, no new whole-component denominator or identity gate.
Next: establish the allocation ownership and write footprints of `0x247c0f0`,
`0x2447f90` and `0x246e3a0` before extending this direct-access result to
transitive cleanup noninterference.
