# RE-007 #3916: available-margin relocation recovery

Component `risk`; Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference snapshot: `c631c4a869529abfea2c8e8e3e4a02f509b33455`.
Static inspection only. New MIT replay and tests; licensed Rust recovery reused
from `RE-007-node115-margin-folds`, with exact file provenance recorded.

## New result

The complete available-margin FDE **0x3beb700..0x3beb972** has 626 bytes.
The earlier fold packet compared its instructions with 14 address operands
excluded. This packet builds the same complete function without the unrelated
jemallocator build dependency, then independently places **13/14 operands**.
It does not claim new arithmetic, new function coverage, or a new implementation
of the helper bodies. The focused catalogue record is retained separately;
no registry or gate changes are requested.

| Complete-body comparison | Raw equal bytes |
| --- | ---: |
| Unplaced compiler output | 571/626 |
| Independently supported placements | 622/626 |
| Including one explicitly observed literal placement | 626/626 |

The final row is conditional binding consistency, **not independent full
identity**. The only remaining field is offset 588: a reference to an
`internal error` literal at 0x7bad6b. There are 151 identical literal occurrences
in `.rodata`; the focused RIP-relative xref search found no disjoint direct
reference to that copy. Replay lists every candidate and rejects every
alternate placement against the complete scored body. This does not establish
why the original linker chose that copy. No instruction bytes are masked or
transplanted. `compiler.hex` is unmodified compiler output; `placed.hex` applies
only compiler-recorded RELA fields using `S + A - P` (or GOT slot + A - P).

## Original observations and boundaries

Addresses are original ELF VAs; replay maps them through ELF sections, verifies
the entire artifact digest and decodes actual FDEs. The scored function's
incoming call at 0x3beb64c resolves through a GOT relocation to its start.
Complete target, source and disjoint witness extents are checked. Direct
intra-function branches must land at instruction boundaries.

Twelve operand bindings have disjoint instruction witnesses, retained as
compact original bytes in `witnesses.json`. The witnesses include totals,
position summary, signed-subtraction logging, deque lookup, panic calls, the
Result error text and its vtable. The long lookup witness is decoded completely
but only its selected call bytes are stored. Six GOT slots resolve through
ELF RELATIVE records to real FDE starts. The vtable's drop/size/alignment prefix
is 0/0/1 and its method relocation points to a real FDE; the method body and
trait identity remain unproved.

The thirteenth binding is established by **unique data contents** rather than
an external text reference: the Location with path
`l1/src/clearinghouse/user_state.rs`, line 89, column 60, occurs exactly once
among ELF RELATIVE-backed Location records, at 0x6476570. Other Location roles
are checked against their exact paths, lines and columns plus external
witnesses. Local Rust source locations are intentionally different and are
mapped by semantic role, not claimed to reproduce original source line layout.

The scored body is unavailable to the replay's section reader until bindings
are frozen and compiler relocations applied. The unresolved literal address is
explicitly carried over as an observation from the old focused record.
No read of its scored displacement is used to label it independent.

## Rebuild, tests and controls

From repository root, no required arguments:

```sh
python3 research/work-items/RE-007-i3916-risk-rebuild-available-operands/replay.py
```

Linux x86-64, rustc 1.95.0, LLVM 22.1.2; Python with Capstone and pyelftools.
Cargo builds offline and locked, at most two jobs, release opt-level 3,
overflow checks enabled, ThinLTO, 256 codegen units and four for the rows crate;
`RUSTFLAGS=-C save-temps`. The packet's four tiny crates depend only on each
other and std. No registry, allocator source tree or historical Git object is
needed. Two clean builds require identical function bytes and RELA records.
The full compiler body hash must also equal the earlier packet's body hash.
These are reconstruction settings, not recovered original build provenance.

Nine Rust tests pass, including 312 isolated subtraction cases against i128
expectations, signed endpoints, missing u64::MAX assets, saturation reporting,
unsigned-to-signed rejection, cross/isolated rejection and oracle bounds.
The imported tests also cover totals and deficit collection. **Summary and
logging are declared stand-ins**: these tests validate this wrapper's behavior
under that interface, not the target's maintenance-tier or logging internals.
Only independently compiled reconstruction test executables are run.

796 corruption controls reject changes to every body byte, each binding,
relocation kind/addend/inventory, both extents, placement base and every alternate
literal copy. All formerly excluded operand bytes are included. Undoing the
relocations recovers the original compiler body exactly. No byte equality is
claimed for helper bodies. Source/FDE boundaries do not prove CIE/LSDA or
whole-program unwind identity.

`inputs.json` pins only the two necessary ELF/FDE readers. The source snapshots,
focused prior and catalogue records avoid mutable registry-wide hashes.
`source-provenance.json` records reused files and the allocator removal/new tests.
Replay is also checked from two different isolated absolute repository roots
containing only this packet, those readers and the authenticated target.
Exact commands and results are in `validation.txt`.

## Negative experiments and remaining gaps

Before selecting this operand gap, bounded dispatcher and range-wrapper source/
compiler experiments failed to produce complete matches. Their sizes and compiler
errors are retained in `negative-experiments.txt`; none is offered as an
implementation or coverage improvement. Existing pinned sources were not edited.
The new packet's source snapshots preserve the prior successful available body.

The one duplicate literal placement, position-summary and totals internals,
logging, panic and vtable-method implementations, application ownership,
exception metadata and whole-ELF integration remain open. This is a bounded
raw comparison improvement, not full risk reconstruction or target differential
execution. Next establish independent provenance for the unreachable literal's
pool selection or replace the declared summary stand-in with a validated closure.
