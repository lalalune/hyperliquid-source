# RE-011 #3918: independent JSON precompile-result envelope

Component: evm. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source snapshot: `2e068446739e6ef1ffb577b2d4774b5cbfa41ed2`.
New MIT Rust candidate and replay, confined to this packet. No gate changes.

## Gap and ownership

The existing `RE-011-node115-evm-block-writers` packet explicitly leaves the
982-byte JSON ReadPrecompileResult writer at `0x5af5b00` open: its previous
matching build used const-hex 1.20 rather than the recovered dependency.
The active comparison shards contain the adjacent MessagePack writers, but no
window at this start. This packet recovers the complete JSON envelope control
flow independently of that incompatible dependency build. It does not repeat
the pending human-readable MessagePack result recovery or claim to repair the
previous byte-identity gap.

Consulted repository scope/task/REA instructions, components, seed catalogue,
active byte-window shards, evm-call-outcome-codec-115, prior worker envelope,
binary-result/string packets and the block-writers packet. Exact relevant
component and adjacent registry records are saved in `focused-records.json`.
The new candidate has no Cargo dependencies. No existing registered source,
pinned source file, registry, generated catalogue, or prior evidence was edited.
The supplied coordinator snapshot was used without network refresh.

## Original observations

All addresses below are ELF virtual addresses. `replay.py` authenticates the
entire target and re-parses the actual FDE `[0x5af5b00,0x5af5ed6)`. Its complete
982 bytes decode to 229 instructions; Capstone and the existing independent
subset decoder agree on instruction lengths. All direct local branches and
four jump-table arms land on decoded instruction boundaries. The table at
`0x93d270` selects tags 0/1/2/3 in the order Ok/OutOfGas/Error/UnexpectedError.
`observations.txt` is the bounded original body, including instruction bytes;
`report.json` records the body hash, FDE, table and all 17 call sites.

A focused E8 scan, followed by instruction decoding of each containing FDE,
finds direct calls at `0x50561f8` and `0x5056317`, both in
`[0x5056020,0x505651c)`. This is a direct-call census, not indirect caller closure.
Ownership follows the four literal variants, the gas_used/bytes field names,
and the earlier target-bound type attribution, not address adjacency alone.

Observed input is a tag word, gas at +8 and bytes-helper argument at +16.
The serializer points to a capacity/data/length buffer descriptor. Unit variants
append a quote, their string body, and a quote. Ok appends `{"Ok":{`, initializes
a compound descriptor with state 0 and variant flag 1, and calls gas_used then
bytes. Each nonzero helper result returns immediately, preserving prior and
partial helper writes. On a successful helper return, compound state 1 takes an
invariant panic path. After both successes, the updated variant flag controls
the inner closing brace; the outer brace is unconditional. Single-byte appends
reserve only at length == capacity, requesting one additional byte.

The helper mapping is explicit:

| Candidate external | Original target |
| --- | --- |
| string_body | 0x50a3510 |
| gas_field | 0x5077210 |
| bytes_field | 0x507a4c0 |
| reserve | 0x5963a10 |
| invalid_compound | indirect slot 0x64df730, called at two invariant sites |

Names and Rust types are inferred from this data flow. The input's trailing
bytes representation is an opaque stand-in; only its address is passed onward.
The candidate's C ABI and repr(C) prefixes make the comparison inspectable,
but do not establish compatibility with the complete target Rust ABI.

## Implementation and comparison

`candidate.rs` independently implements this entire envelope, with explicit
helper boundaries. `probe.rs` supplies synthetic helpers and executes only the
new Rust. The original instructions are interpreted, never run natively.
The existing instruction interpreter poisons caller-saved registers after calls.
Its three source dependencies are individually pinned by `inputs.json`.

2,246 cases compare full output including preserved prefix, final capacity,
return word, reserve length/additional trace, helper order, field argument value,
and compound state/flag seen by each helper. Cases include all four tags,
0/3-byte prefixes, 0..21 spare bytes, zero/u64::MAX gas, independent 0/2 helper
state transitions, variant flags 0/1, and both failure points. Helpers append a
visible G/B marker even before failure, testing partial-write retention.
Two extra failure/state combinations verify that nonzero errors return before
the state-1 invariant check. Two separate subprocess cases check both panic
sites (candidate exit 77). All 229 instructions are reached across these cases.

Debug and optimized builds agree with all 2,246 interpreted target cases.
Four independently compiled wrong implementations are rejected: over-reserve
on equality (helper-contract abort), swapped unit names (88 mismatches), lost
error return (1,410), and omitted conditional closing brace (352). The reserve
mutant's -6 exit is an expected negative result, not a passing serialization.
A scratch target mutation changes the opening brace to a bracket: the digest
guard rejects it, and separate interpretation of the deliberately corrupted
scratch image disagrees on 2,114 cases. No stored artifact is changed and no
normal replay guard is disabled.

The helpers deliberately model only their boundaries. Reserve uses
max(2*capacity, length+additional, 8), string_body copies the known safe names,
and field helpers append markers and injected results/states. These are explicit
assumptions; no concrete gas/hex/JSON escaping or allocator semantics are claimed.
The panic probe uses process exit rather than modeling target panic internals.

A real compiler-produced object is also compared. The complete candidate symbol
is **776 bytes**, versus **982 target bytes**: an extent mismatch, not identity.
`candidate-body.hex` retains the unmodified compiler body, and `report.json`
retains every relocation (21 records) and every target call. No operands are
masked or placed. Compiler external GOT calls differ from target direct calls;
string/table placement, helper closure and panic ABI remain unqualified. Two
independent object compilations are byte-identical. No aligned-byte percentage,
matched-window credit, or whole-function binary equivalence is asserted.

## Replay and checks

From repository root, offline, no arguments:

```sh
python3 -B research/work-items/RE-011-i3918-evm-rebuild-json-outcome/replay.py
python3 -m unittest tests.test_evm_call_outcome_codec_115
make doctor verify > work/w34-doctor-verify.log 2>&1
make reproduce > work/w34-json-reproduce.log 2>&1
(cd research/work-items/RE-011-i3918-evm-rebuild-json-outcome && sha256sum -c MANIFEST.sha256)
git diff --check
```

Requires Linux x86-64, rustc 1.95.0, Python, Capstone and pyelftools. Rust edition
2021, opt levels 0/3; standalone object opt level 3. All compilation is serial.
Source paths are remapped to /recovered. No Cargo registry paths or registry
hashes are permanent proof inputs. Transient builds and full case output go to
ignored work/w34-json-outcome. Replay checks the retained native body and original
disassembly, and prints the report; `validation.json` records exact runs.

Two isolated copies at different absolute paths reproduced identical reports.
Each contained only this new packet, the three pinned Python source files and
the authenticated target. The existing 27 codec tests pass, including their
2,112 serializer and 3,584 visitor comparisons. Doctor/verify and inventory
reproduction passed. Full suite and catalogue remain coordinator-owned.

## Limits and next question

This is a complete envelope-body recovery under stated helper contracts,
not a concrete complete JSON encoder or integrated crate implementation.
Invalid tags, invalid buffer descriptors, allocation failure/overflow, real
panic behavior, full input layout and native helper implementations remain open.
No target execution, services, networking, keys or external mutation occurred.
The next substantive step is recovering the concrete JSON field helpers at
0x5077210 and 0x507a4c0 and joining them without marker stubs; separately, the
982-byte compiler shape and its call/data relocations still require closure.
