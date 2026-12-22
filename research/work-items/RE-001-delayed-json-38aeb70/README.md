# RE-001 #3906 — Which field does the JSON delayed-action visitor drop?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d906e7bb00549c7847d4b09b183c91c174cb7795. Foundation allocation,
one vendored-crates comparison. The caller in RE-001-node115-foundation-json-book-pairs
left the 560-byte callee unmatched. This packet tests the cleanup offset
and distinguishes the callee from a copy in another part of the ELF.

## Reproduce

Run from repository root with fresh output directories on Linux x86-64.

```sh
p=research/work-items/RE-001-delayed-json-38aeb70
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" delayed-a
bash "$p/build.sh" delayed-b
python3 -B "$p/census.py" work/delayed-{a,b}
objdump -d -Mintel --start-address=0x38aeb70 --stop-address=0x38aeda0 artifacts/node/115/hl-node
```

Static only. build.sh compiles two driver configurations without linking
or running them. Each build uses a fresh offline Cargo target and the
RE-001-node115-foundation-smallmap-content-wave5 lock, rustc 1.95.0,
LLVM 22.1.2, opt-level 3, checked overflow and 16 driver codegen units
with local ThinLTO. The allocator comes from RE-001-node115-l1map-sampler.
See offline.log for input hashes and tool versions. The comparison adapts
RE-001-clearinghouse-vec-38b1700 and uses the relocation and CFI readers
from RE-001-unvalidated-pairs-3b7cc20 and RE-001-node115-l1map-nested-rows.
For regeneration append --write to the census command, run
`python3 -B "$p/register.py"` and stage the packet before `make catalogue`.

## Evidence

All addresses are ELF VAs with exclusive ends. The call e899088fff at
0x3fbe2d2 in [0x3fbe210,0x3fbe4d7) reaches [0x38aeb70,0x38aeda0).
At 0x38aebf5 the visitor calls 0x3f4cb30 to test for another row.
At 0x38aec31 it calls 0x3fd7b40 with DelayedAction at 0x7badf5
and six relocated strings at 0x64765e8. All match the derive in order
(user, action, id, is_frontend, expires_after, broadcaster).
The comparison with 2 at 0x38aec40 selects the element error path.
Success copies 0x138 bytes plus two words. Full capacity takes the
growth call through 0x64e6028 to 0x43bbf70. Each append advances by
0x148 bytes. The two indirect copies use memcpy from 0x64df508.

On failure the drop loop adds 16 at 0x38aecb0 and calls 0x3d8e910 at
0x38aecd0. On growth unwind the pending row starts at rsp+0x180,
and 0x38aed28 passes rsp+0x190 to 0x38f74f0. Both drops therefore
operate on the same field. Both read a word and subtract 0x86,
substitute 20 on borrow, then decrement and test against 89. Inputs
below 0x86 take slot 19, 0x86 takes the default, and 0x87 through
0xe0 use slots 0 through 89. Larger words take the default.
The 90 signed offsets at 0x7bddc4 and 0x79e718 resolve within their
respective FDEs. Numbering destinations by first appearance gives
the same 31 classes in both tables. This supports a common action
layout. Individual variant meanings and handler equivalence remain open.

## Implementation and comparison

row.rs instantiates growth in a separate rlib. The six-field layout
from RE-001-node115-residual-delayed-visitor places expires_after at 0,
action at 16 and broadcaster at 0x125. The user bytes, ID, collection
alias and payload variants are layout models. With only the row reader
the compiler emits calls to DelayedAction drops. This control has the
same length but misses eight bytes outside relocation fields, including
the cleanup pointer adjustment. Adding a Vec<ActionLayout> reader
in driver.rs produces separate calls for the action field.

Two clean builds reproduce 498/560 raw bytes and all 492 outside 17
four-byte PC32, PLT32 or GOTPCREL object relocations with addend -4.
census.json records each symbol, original target, displacement position,
raw code, both dispatch tables and the control. bodies.bin contains the
unmodified compiled function. Replay places each relocation and checks
all target bytes, GOT entries and field strings. CFI matches accounting
for the CIE link, personality, initial PC and LSDA pointer. Both 84-byte
FDEs and the 68-byte exception table at 0x2cf598 are recorded.
The comparison rejects length changes, both one-byte shifts, a bit flip
at every byte, swapped drops and the different bindings at 0x2675fd0.
That copy matches outside the fields and calls 0x1f5ab90 for its row.
It is excluded. No vtable operand occurs in this visitor.

## Results and limitations

One relocation-qualified dependency window, zero raw-equal. Two
already registered helpers also compare in these builds. 0x3f4cb30
gives 291/303 raw and 291/291 outside fields. The Vec drop 0x38fd410
gives 172/194 and 170/170. No helper credit. The element reader is
6412 versus 6104 bytes. Both action drops are 730 versus 4365 and
4108 bytes. Transitive panic data, allocation, nested decoding and
cleanup remain open. No gate, runtime or integrated ELF claim.
Next compare the paired cleanup blocks for slot 19 across both tables.
