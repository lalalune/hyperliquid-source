# RE-001 #3906 — Does 0x38a75c0 collect DelayedAction rows from MessagePack?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 176dfdc5d162e2c15c84becfad9f9660fd36fe20 plus the JSON probe
a2e4c00b6c. Foundation allocation, one vendored-crates comparison.
RE-001-node115-residual-delayed-visitor compared the copied-byte visitor
at 0x38a35f0. This packet covers the sequence branch of the same reader.

## Reproduce

From repository root on Linux x86-64, using new output directories

```sh
q=research/work-items/RE-001-delayed-rmp-38a75c0
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/build.sh" delayed-rmp-a
bash "$q/build.sh" delayed-rmp-b
python3 -B "$q/census.py" work/delayed-rmp-{a,b}
objdump -d -Mintel --start-address=0x38a75c0 --stop-address=0x38a785d artifacts/node/115/hl-node
```

build.sh uses rustc 1.95.0, checked overflow, opt-level 3, ThinLTO,
16 driver codegen units and a no-op linker. Each run has a separate
offline locked target for RE-001-node115-foundation-smallmap-content-wave5.
rows.rs uses the RE-001-node115-l1map-sampler allocator ABI. Only object
files are inspected. No target or probe runs. See offline.log for hashes
and versions. To regenerate add --write to the comparison command, run
`python3 -B "$q/register.py"` and stage the packet before `make catalogue`.

## Evidence

ELF VAs, ends exclusive. At 0x320c817 in [0x320c660,0x320cdce) the
instruction e8a4ad6900 calls [0x38a75c0,0x38a785d). Initial capacity
is capped at 0xc7c, the quotient of 1 MiB by the 328-byte stride.
The count at offset 8 is updated at 0x38a766d. At 0x38a767e the loop
calls 0x31ed0f0, whose FDE contains six references to the descriptor at
0x6462a50. Its relative relocation and length resolve to 36 bytes at
0x7943fb, `struct DelayedAction with 6 elements`.

At 0x38a769c tag 2 selects the error path. On success the visitor
assembles a row at rsp+0x188, grows via 0x64e6028 to 0x43bbf70 if full
and copies 0x148 bytes into the next slot. Three indirect copies use
memcpy at 0x64df508. The failed-row path adds 16 to the accumulated
rows pointer at 0x38a7771 and calls 0x3d8e910. Growth unwind passes
rsp+0x198 to 0x38f74f0. Those are the same two action drops and
field offset observed independently for JSON at 0x38aeb70.

## Implementation and comparison

The probe reuses row.rs and the checker primitives from
RE-001-delayed-json-38aeb70. The six-field layout is shared with
RE-001-node115-residual-delayed-visitor. The action variants, user,
ID and map types model layout and ownership only. Instantiating
Vec<ActionLayout> alongside Vec<DelayedAction> yields distinct
out-of-line action drops in the serde_core 1.0.229 VecVisitor over
rmp-serde 1.3.0 SeqAccess. Omitting that second instantiation
gives 602/669 raw, with seven differences outside relocation fields
including both cleanup offsets.

Two clean builds agree on 609/669 raw and 605/605 outside 16
four-byte PLT32 and GOTPCREL records, all addends -4. No other masks.
The checker places each field against the observed destination, checks
the relative GOT entries and memcpy import, and rejects swapped drops,
both one-byte shifts, length changes and one bit flip at each position.
The CFI agrees after accounting for CIE link, personality, PC and LSDA
pointers. Both FDEs are 84 bytes. The 72-byte exception table at
0x2cede8 matches exactly. No vtable operand appears here. bodies.bin
retains the unmodified function and census.json records both bodies'
hashes, the target bytes, caller, helper comparisons, control and unwind.
The twins 0x2684690 and 0x58c9740 agree outside fields but call
0x18edd30 and 0x4acfff0 for elements. Neither earns credit here.

## Results and limitations

One relocation-qualified dependency window and no raw-equal function.
The already registered vector drop 0x38fd410 rechecks at 172/194 raw,
170/170 outside six fields. No helper is added. The element decoder
is 10030 versus 9824 bytes. The modeled drops are 730 bytes versus
4365 and 4108. Allocation and panic paths beyond these calls, full
types and transitive unwind remain open. No acceptance change.
Next compare the nested element reader's sequence and map branches.
