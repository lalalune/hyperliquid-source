# RE-001 #3906 foundation — address-key insert at 0x2dbf410

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree b20e882b0f. **Rejected candidate.** Does the two-crate
insert model of 0x2dbe480 also reproduce the larger address-key function
when rustc inlines the lookup? Two builds reproduce a specific eight-byte
mismatch and a corresponding unwind difference. No registry or gate change.

## Reproduce

From the repository root on Linux x86-64 with Python, pyelftools,
capstone, binutils and rustc 1.95.0. Use two fresh directories.

```sh
p=research/work-items/RE-001-foundation-insert-2dbf410
bash "$p/build.sh" work/addr1
bash "$p/build.sh" work/addr2
python3 "$p/compare.py" work/addr1 work/addr2 >work/addr.log
cmp work/addr.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The probe adapts the MIT harness and comparator in RE-001-foundation-insert-2dbe480.
It uses the repository's MIT L1Map and entry methods from
RE-001-node115-foundation-l1map-insert-calls, the allocator model from
RE-001-foundation-entry-2dba5e0, and the import and caller scanners from
RE-008-node115-l1map-entry-layouts. build.sh specializes two method signatures
and puts occupied replacement in the views crate. The linked probe only drives
ThinLTO. It permits unresolved allocator references and must never be run.
Comparison uses the saved objects. offline.log records versions and hashes,
including the generated module inputs. No captured code was run.

## Observations

The complete .text FDE at ELF VA 0x11a4dec covers [0x2dbf410,0x2dbf9e5).
A direct call at 0x262b74a decodes from the FDE start 0x262aa00.
The two bounds checks reference the same 20-byte message and Location
at 0x642faf0, base/src/l1_map/entry.rs line 64 column 17. See also the
independent branch trace RE-001-node115-loc-edge-2dbf929.

The compiled FUNC and target each span 1,493 bytes. Raw equality is
1,397/1,493. Excluding only the 22 four-byte object relocation operands
(PC32, PLT32 and GOTPCREL with addend -4), equality is 1,397/1,405.
offline.log gives offsets, kinds, destinations and object symbols in order.
Each direct local call also lists the target and source function lengths,
in that order. All six differing instructions are printed with their bytes
at the corresponding target VAs. The target reserves 0xe8 bytes and passes
rsp+0x80 at 0x2dbf8be. The probe reserves 0x108 and passes rsp+0xe8.
The two adjustments and four accesses explain all eight differing bytes.

The LSDA at 0x281e40 agrees over the compiled section length. After the
CIE pointer, PC and LSDA references and trailing CFI padding are excluded,
two DW_CFA_def_cfa_offset values differ by 32 bytes (288 versus 320).
The CIE agrees outside its personality pointer. Pointer identity is open.
The strict comparator rejects the target. An independent object self-check
accepts the unmodified source and rejects truncation, extension and a
low-bit flip at each position, including relocation fields.

## Interpretation and limits

The source models a 20-byte key and a BTreeSet<u64> value. The result is
consistent with different reuse of temporary space for a vacant tree
insertion. The nominal types and compiler cause remain unknown. The
occupied and map cleanup calls reach different destinations 0x2476150
and 0x243a880. Matching sizes do not establish callee identity. The direct
targets 0x23acc00, 0x24bf8d0 and 0x2500360 differ in size from the
corresponding source functions. No helper, twin, vtable or whole-ELF
identity is claimed. Next isolate the vacant entry result's lifetime
across the ring insertion branch while preserving the shared bounds check.
