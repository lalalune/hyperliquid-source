# RE-006 #3915: complete priority-range candidate and call closure

Component: orderbook. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
New MIT research source, independently written from the instruction contract;
standard-library collection implementations retain Rust's upstream licenses.

## Result and scope

A new, small Rust candidate for the **complete** priority range constructor
compiles to 551 bytes; the target FDE is 554 bytes. Two fresh ThinLTO builds
produce identical candidate bodies and relocation records. This is an explicit
**extent mismatch**, not an identity result, truncated comparison or registered
window. No production code or acceptance gate changes.

Unlike the preceding 582-byte candidate, this candidate writes the tree range
directly into the return object and uses the target's 0x38-byte stack frame.
It still differs in bound-dispatch control flow, block ordering and the placement
of result-tag stores. Three fewer bytes does not mean three differing bytes.
The complete raw transcripts, seven actual object relocations, caller edge and
all six outgoing calls are retained in `results.json`. No operands are masked
for the root comparison. The candidate is deliberately kept in this packet
until the remaining differences are resolved.

Consulted `research/components.json`, catalogue seed-candidates (no inferred
address seeds), `RE-006-node115-priority-range`, `RE-006-i3915-range-partition`,
priority-level expiry/cancel packets and existing priority-level Rust. The
previous packet explicitly leaves the complete constructor unmatched. Its
partition matches are prior work, not new byte credit here. This increment adds
a separately buildable full-body candidate, exhaustive finite endpoint controls
and actual post-ThinLTO call binding evidence; it does not repeat the old helper
recovery or restore missing earlier worker work. Coordinator reference was used
without fetching, merging or modifying any earlier evidence.

## Binary observations

Coordinates are linked ELF VAs, ends exclusive. The replay authenticates the
whole artifact, parses actual `.eh_frame`, completely decodes the constructor
`[0x4dce580,0x4dce7aa)`, and checks that every direct jump lands on an instruction
within the interval. It decodes the caller's complete FDE at `0x5911890` and
checks the direct edge at `0x591196e`. This corroborates priority-insertion
ownership; no assertion of all indirect callers or a whole-component denominator.

Five direct calls are explicitly retained: tree range search `0x4d3a440` and
four endpoint searches alternating `0x57f2e20` (inclusive partition) and
`0x57f30a0` (strict partition). The sixth is the slice-bound failure through
`0x64df570`, R_X86_64_RELATIVE addend `0x16817e0`. The compiler's five PLT32
relocations bind the same logical helper roles. The other two are a PC32 panic
location and GOTPCREL slice-bound failure. These are relocation records from
an unmodified compiler-produced object, not guessed instruction masks.

The fresh build's two 390-byte partition bodies are raw-equal to the native
callees, tying all four source endpoint calls to the correct strictness. The
1,760-byte tree helper's raw bytes differ. Its 18 real relocation fields cover
72 bytes, yet **205 other byte positions differ**; equal size and plausible
symbol names therefore do not close this call. Its separate object relocation
comparison is preserved without treating a root call as proof of its callee.
Panic metadata and panic implementation identity remain external. No vtable
calls occur in this selected constructor; allocator, map producers, invariants,
iterator consumers and whole-ELF identity are outside the comparison.

## Contract, assumptions and controls

The generic Rust function includes the reversed-bound guard, all nine endpoint
kind pairs, ring endpoints, native empty-variant distinction, and tree dispatch.
The priority specialization sorts priority descending then order ID ascending.
It assumes valid sorted unique ring rows and valid Rust tree storage. Invalid
bounds return the empty variant before either collection is touched; a valid
empty selection retains the ring/tree variant. The code does not invent a
native response to malformed pointers or corrupt collection headers.

`cases.rs` uses a linear membership oracle with an independent explicit numeric
comparison, not partition_point or the recovered derived comparator. Each of
debug and release executes 116,640 ring/tree selections: lengths 0/1/2/6/12,
16 physical ring-head positions, 27 endpoints (unbounded, included, excluded),
priority 0/1/9/MAX and order ID 0/1/MAX, absent endpoint, reversed endpoints,
equal endpoints and ranges crossing the physical wrap. A second test checks
empty enum variants explicitly. Eight independently compiled source mutations
must fail unchanged tests; compilation failure does not count as rejection.
Five changed native call displacements fail the call contract with the digest
check intentionally bypassed. No captured code is executed or emulated.

These finite tests support the candidate's logical contract. They do not prove
native execution equivalence, corruption behavior of Rust collections, or the
unrecovered source spelling. Failed candidate identity is retained openly.

## Replay and validation

From repository root on the assigned Linux checkout:

```sh
python3 research/work-items/RE-006-i3915-orderbook-rebuild-priority-range-body/replay.py
make doctor verify > work/w22-priority-range-body/doctor-verify-final.log 2>&1
git diff --check
```

Replay requires Python, Capstone, pyelftools, binutils/hash utilities and installed
rustc 1.95.0. It needs no arguments, network, Cargo download or captured execution.
It compiles sequentially (one compiler at a time), uses 16 codegen units like
Cargo release defaults, and ThinLTO; build jobs never exceed two. Flags:
`--edition 2024 -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie
-C codegen-units=16`; library embeds bitcode, final link uses `-C lto=thin
-C save-temps`. The probe executable is inspected, never run. Only independently
authored test executables run. All transient builds/logs go under ignored
`work/w22-priority-range-body/`. `validation.json` records revision and versions;
`checks.log` retains original offline results. Replay checks retained results
and the root-relative manifest. No inventory/literal analysis changed, so
`make reproduce` was not required. Coordinator owns the full suite/catalogue.

Next: resolve the constructor's bound-dispatch and tag-store code generation
without changing its tested semantics, then prove panic data/callee closure.
No new matched bytes or full-function identity credit is claimed.
