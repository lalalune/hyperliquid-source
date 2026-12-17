# RE-010 #3924: preparation parser-error ownership edges

Component: action-dispatch. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline: `db0da035ef63a811b35d9c6f1a87eb9cda44f2f4`.
Fetched reference: `a3b36188d87ce1d2586de20425b261b58850664f`.
All addresses are linked ELF VAs; ranges are end-exclusive.
New independently authored MIT checker; static inspection only.

## Bounded question and overlap

The preceding evm-guard-cone packet left preparation's register-indirect
transfers unresolved. This increment resolves the two error calls in each of
three preparation copies through their concrete object producers. It also
corrects the earlier suggested “preparation internal jump table”: the only
non-RIP indirect jump is a caller-supplied callback, not a local switch.

The transfer-handlers packet already establishes the address parser grammar
and slot 0x64e0b88 -> 0x150d640. No grammar or Rust implementation credit is
claimed here. Searches of existing packet Markdown found no recovery of the
three error object tables below. The fetched-main path comparison found no
new dispatch packet beyond the prior local guard packet's absence on main.
Catalogue action-dispatch scope warns against treating agent splits as original
boundaries; seed-candidates.json explicitly has no inferred address seeds.

## Observations

The preparation FDEs are 0x2c36330..0x2c36762,
0x557cfa0..0x557d3d2 and 0x557d3e0..0x557d812.
At offsets +0x3d and +0x9e they call the parser, giving it output
at rsp+0x10. If its byte tag equals 1, they load the error object from
rsp+0x18, read its first qword and call that table's first entry:

| Copy | First error call | Second error call |
| --- | --- | --- |
| central | 0x2c36382 | 0x2c363e3 |
| timed | 0x557cff2 | 0x557d053 |
| recording | 0x557d432 | 0x557d493 |

These are object cleanup edges, not additional action handlers. Both paths
converge on error word 0xbb at output+0x10 and result qword 1 at output+0.
The success branch bypasses the corresponding error callback.

Parser 0x150d640..0x150d941 has three direct error-producer calls. Their
normal returns preserve RAX until the common store at 0x150d925 writes the
object pointer to output+8 and byte 1 to output+0. The producers each call
one allocation constructor, which places the following table pointer at the
returned object's offset zero:

| Producer | Constructor | Object bytes | Table | Slot-zero target |
| --- | --- | --- | --- | --- |
| 0x14cbe40 | 0x14cbfc0 | 0x48 | 0x63fa1c8 | 0x14cb660 |
| 0x14cbdd0 | 0x14cc590 | 0x50 | 0x63fa198 | 0x14cb790 |
| 0x14ccab0 | 0x14cc440 | 0x48 | 0x63fa408 | 0x14cb660 |

The tables use R_X86_64_RELATIVE entries (type 8). The checker follows the
RIP-relative table LEA, stack header store, SIMD header load and object store;
it checks that the header value and destination register are not overwritten
between the load and store. Allocation size and slot 0x64df480 are checked.
It checks wrapper preservation of RAX through the return.

Both slot-zero targets conditionally call 0x1553950 for metadata at object+0x10,
then tail-call deallocation slot 0x64df4a0 with their respective 0x48/0x50
object sizes. Target 0x14cb790 also conditionally deallocates the buffer
described at +0x38/+0x40. “Cleanup/destructor” is an inferred role grounded
in these operations; exact original Rust types and method names are unknown.
The two possible target addresses apply to each of the six sites on normal
parser error returns. This is a bounded target set, not dynamic execution
coverage of every input.

The other two register-indirect transfers in each preparation are different:

* Normal error exit at +0x123 tail-jumps through [input4.table+0x20].
* The out-of-normal-CFG block calls the same slot at +0x421, before
  _Unwind_Resume. Exception-table reachability is not proved here.

At entry RCX is retained in RBX. Both callback sites pass RDI = RBX+0x18,
RSI = [RBX+8], and RDX = [RBX+0x10]; table pointer [RBX] is null-checked.
The normal site loads its target into RAX and restores the stack/registers
before jumping. The caller-supplied target set remains unknown. There is no
basis to merge this callback with either parser-error destructor or a handler.

## Replay and evidence

From repository root:

```sh
python3 -B research/work-items/RE-010-i3924-action-dispatch-ownership-parser-error-edges/check.py
(cd research/work-items/RE-010-i3924-action-dispatch-ownership-parser-error-edges && sha256sum -c MANIFEST.sha256)
```

`observations.json` retains selected original instruction bytes, table bytes,
relocation addends, exact FDE extents/file offsets, LSDA pointers and full
function hashes. It is compact evidence, not a whole disassembly dump.
Use `--record` to regenerate it explicitly. No instruction operands are
normalized or masked. The checker reads actual .eh_frame FDE records through
tools/fde_extents.py, decodes every byte in twelve extents, and checks local
direct-branch landings. It does not import earlier packet code or test results.

19 in-memory controls reject: three table-entry substitutions; three reversed
parser-result branches; three altered callback slot loads; three call-for-jump
substitutions; three shortened FDE ends; the parser output pointer offset;
and three altered constructor table LEAs. The correct target passes again
after every control is restored. These controls test the evidence predicates,
not malicious input behavior.

Tools: Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU objdump 2.42,
Linux x86-64. Intel disassembly. Calls are assumed to preserve SysV callee-saved
registers and return normally for the normal-flow CFG. No target execution,
emulation, networking, builds, Rust comparison or byte-identity credit.

## Results, failures and remaining gaps

Six previously unresolved parser-error call sites now have a two-target set
through three independently checked constructor paths. Twelve FDE extents
support this bounded proof; no whole-component denominator or gate change.

`offline.log` records focused replay, doctor/verify and reproduce results.
Full suite/catalogue validation remains assigned to the coordinator.
An initial checker used +0x411 instead of +0x40d for the cleanup-block load
and failed with KeyError; corrected from decoded instruction boundaries.
A controller heredoc failed with “no space left on device” before remote
execution; single-argument command delivery proceeded successfully.

Not implemented/measured: Rust reproduction, full parser semantics, original
error types, allocator/metadata-helper closure, callback producer target sets,
LSDA action/callsite decoding and exceptional behavior, other callers, full
component identity. Existing packets and commits remain unchanged.
Next: trace the fourth preparation argument's table producers at actual
handler callsites to resolve the +0x20 callback without guessing its type.
