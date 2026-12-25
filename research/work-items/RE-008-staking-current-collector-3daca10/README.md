# RE-008 #3928 · Current stake collector at 0x3daca10

Staking, Linux x86-64 hl-node #115, ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ff3b7312af. Partial identity result. The question is which
stake word survives the active-signer filter in both loops of the
private callee marked C in RE-008-i3928-staking-function-inventory-115.

## Observations

The call at 0x4224227 in 0x4224130 goes to the full FDE
[0x3daca10, 0x3daced7). The ring path walks 40-byte entries. The tree
calls at 0x3dacaa3 and 0x3dacc75 go to 0x37c2ef0. At 0x3dacaad
and 0x3dacc83 the collector loads from the value pointer plus eight.
The first search calls the predicate at 0x42302d0 from 0x3dacad4.
The subsequent loop copies the owner's 20 bytes twice. Instructions
at 0x3daccac and 0x3daccb3 reload four bytes at +16 and sixteen at +0.
The indirect call at 0x3daccc1 uses slot 0x64e4f48, relocated to
0x3c3f5a0. The predicate uses that same slot. Both paths reach
0x42320d0 for error cleanup, memcmp via 0x64dfb50 for tree keys and
0x4553fd0 for ring search. The growth call at 0x3dace67 goes to
0x43bd910. The success path keeps the original owner.

## Implementation and comparison

[census.py](census.py) reuses the authored projection and tests from
RE-008-i3928-current-stakes-115. [rows.rs](rows.rs) separates the tree
step. The allocator is from RE-008-staking-pending-step-3d6b810.
The inferred second word is current stake. Passing the copied owner
by value to the external profile resolver reproduces the reloads. A
borrow in that exact source context gives 1,207 bytes. This discriminates
between two builds without uniquely identifying the original signature.
Selecting the minimum word instead gives 1,223 bytes with unchanged
caller code but changes the first load at +0x9d from 488b4a08 to 488b0a.

Two independent rustc 1.95.0 ThinLTO compilations give identical records.
The unlinked STT_FUNC in [bodies.bin](bodies.bin) has 1,179/1,223 bytes
equal raw. All 1,175 bytes outside the twelve four-byte RELA fields agree.
Only PLT32 and GOTPCREL with zero input and addend -4 are placed. The
ordered offsets, symbols, destinations, pre-placement and placed bytes
are in [census.json](census.json). Each destination shifted by one, each
single byte flipped at bit zero and a start shifted by one are rejected.
The target CIE personality slot resolves to 0x5cad7b0. FDE instructions
and the 28-byte LSDA agree. Context checks also reproduce 0x4224130,
0x42302d0, 0x4553fd0 and 0x43bd910 outside their own fields, including
their CFI and any LSDA. No new counts for these four.

## Reproduce

From the checkout root with Python 3.12, pyelftools 0.33, rustc 1.95.0
on Linux x86-64 and writable work/. The flags in census.json include
edition 2024, opt-level 3, checked overflow, PIC, 16 codegen units and
import-instr-limit=135. The linker is disabled with -Clinker=true to
inspect saved post-LTO objects. This direct rustc probe needs no Cargo
graph. The only executable tested is the local Rust test harness.

```sh
p=research/work-items/RE-008-staking-current-collector-3daca10
python3 -Bu "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3daca10 --stop-address=0x3daced7 artifacts/node/115/hl-node
```

Regeneration uses `python3 -Bu "$p/census.py" --write` followed by
`python3 -B "$p/register.py"` and `make catalogue` for registration.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) includes five Rust tests covering ring and tree inputs, 0/1/64/65 hits, missing profiles, signer misses, extreme stakes, zero weights and duplicate keys.
- Proof of change: [Comparison and controls](census.json) records the full source, target and two alternative builds of this collector. Only this one extent is registered.
- Runtime logs: [Offline checks](offline.log). Neither captured executable ran.

## Remaining gaps

The placements bind call roles to observed destinations. They do not link
a complete node. In this build the tree step is a five-byte thunk to a
520-byte iterator against 552 bytes in #115. Error drop is 99 against
842 bytes. Both are retained in gaps. The profile resolver and active
builder remain external, as do allocator and unwinder implementations.
The remaining caller edges, transitive code, data, vtables and executable
layout are open. No component gate change. Next compare the tree step
in a shared codegen unit with the single-unit build of
RE-008-staking-owner-minima-3d70a50.
