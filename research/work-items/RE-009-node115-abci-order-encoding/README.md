# RE-009 #3923 · Order encoding at 0x37b97a0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e7242e5127. ABCI observer path, one shared action-wire window.
All addresses are linked ELF VAs.

## Evidence

The [payload selector](../RE-009-node115-abci-action-payload/README.md)
at 0x36c5720 passes the Order at action +8 via the call at 0x36c5953.
The slot at 0x64e8f90 resolves to FDE [0x37b97a0,0x37b9b9d).
The [previous comparison](../RE-009-node115-abci-order-framing/README.md)
left eleven different bytes in the error path at 0x37b9977. This build
reproduces the load of the result pointer, store of 317 and load of vector
capacity there in target order. No special GVN limit is needed.

The [Rust model](probe.rs) checks the tag-3 priority limit of 100,000,000
before a separate inlined checked conversion. At 0x79c32c the four relative
table entries select big-endian 0, 1, 2 and priority plus 3. The builder
branch writes 0 for absence or 2/3 for empty/nonempty shares. Present
builders contribute an address and big-endian fee. A nonempty list adds
a byte count and 28 bytes per share. More than 255 shares returns 317.
The earlier priority error 182 takes precedence. These names and the
division into Rust functions remain inferences.

## Implementation and comparison

[Raw compiler output](bodies.bin), [FDEs, relocations and controls](census.json)
and [offline output](offline.log). Among ten 1,021-byte FDEs, only this
one matches. One qualified window, zero raw matches, zero unmatched in
the selected one-function scope. 964/1,021 raw bytes agree, 957/957
outside sixteen four-byte object RELA fields. The verifier checks each
PC32, PLT32 and GOTPCREL destination and the four table offsets, then
places all operands and requires all 1,021 bytes. CFI and LSDA agree.
The personality reference remains unresolved. The registered source
is the unplaced compiler output.

With identical flags the earlier combined validation misses 71 bytes.
Four source mutations change the cap, fee byte order, share error and
group offset. Each fails, as do changes to the opcode, each destination
and each table entry. Synthetic Rust tests at two optimization levels
cover 0/1/255/256 shares, priority limits, overflow and row order.

The same two builds reproduce the extension 0x3d98140, cleanup 0x3d89bd0
and RawVec helpers 0x43bd910 and 0x43bd550 outside RELA.
[join.py](join.py) also rebuilds twice with the
[418-tag error model](../RE-001-i3925-vaults-error-drop/README.md).
The Order code stays identical and the relocation at +0xb2 names the
rebuilt 0x42320d0 destructor. Its nested drops at 0x4232440 and 0x4233f10
match again. No helper or twin credit.

## Reproduce

From repository root with the locked wrapped-action and error-drop
dependencies cached, Linux x86-64, rustc 1.95.0, Python and Capstone
versions in the log. The scripts use three Cargo jobs, thin LTO, three
codegen units, optimization and checked overflow. Only synthetic tests
execute. Use `--write` to regenerate the two raw files.

~~~sh
d=research/work-items/RE-009-node115-abci-order-encoding
bash "$d/run.sh"
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/register.sh"
make catalogue
make verify catalogue-check
~~~

This leaves external row encoder 0x3be5030, allocator internals, other
status payloads, final link layout and component identity open. No gate
change. Next compare the selector's handling of the returned vector at
0x36c5720 with this body in the same build.
