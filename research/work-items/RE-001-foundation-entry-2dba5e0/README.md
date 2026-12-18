# RE-001 / #3906 — two foundation L1Map entry lookups

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision 12f061ca5e. Question from #3906 — do the two previously
unregistered entry candidates agree with the existing Rust map implementation
when the tree search stays out of line?

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, GNU binutils,
Python with capstone and pyelftools (versions and hashes in offline.log).

```sh
p=research/work-items/RE-001-foundation-entry-2dba5e0
bash "$p/build.sh" work/entry1
bash "$p/build.sh" work/entry2
python3 "$p/census.py" work/entry1 work/entry2
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use fresh build directories. To regenerate, append `--write` to the census and
registration commands in that order, then run `make catalogue`. The registration
uses tools/register_census_delta.py and routes just those entries to fp-foundation.
The comparator and registrar adapt the MIT RE-001-node115-l1map-level-defaults
packet. Imports, rel32 scanning and the allocator model come from the MIT
RE-008-node115-l1map-entry-layouts packet. The build appends concrete users
to an unchanged copy of src/node115-base/src/l1_map.rs in work/. The other module
uses the same tree type directly. These are std-only compilation probes without
Cargo dependencies. The cdylib link drives ThinLTO with unresolved allocator
symbols permitted. No library or captured code is loaded or executed.

## Evidence

All coordinates are ELF VAs, ends exclusive. Both extents come from .eh_frame
and lie in .text. census.json lists the FDEs, hashes, call sites, every object
relocation and target destination in matching order. offline.log retains caller
instruction bytes (linear decode from containing FDE start), symbol bindings
and raw exception bytes. Reproduce the key and caller observations with

```sh
for bounds in '0x1d65ea0 0x1d65fb5' '0x1d660c0 0x1d661b7' '0x24c8c30 0x24c8edc' '0x2a8572f 0x2a857ca' '0x2db4d10 0x2db50ea' '0x2dba5e0 0x2dbab3c'; do
  set -- $bounds
  objdump -d -Mintel --start-address="$1" --stop-address="$2" artifacts/node/115/hl-node
done
```

* 0x29a96b7 calls 0x2db4d10. The entry shifts a capacity by six at
  0x2db4f4a and copies 32 key bytes at 0x2db4fbe. The call at 0x2db4feb
  reaches 0x1d65ea0. The latter subtracts four successive little-endian
  qwords with borrow and combines the differences. The model uses unsigned
  four-limb ordering, a 32-byte key and a plain 32-byte value.
* The same caller FDE at 0x2a84e60 passes either 0 or 1 from a zero test at
  0x2a85739 and passes 2 at 0x2a857c0. Both calls reach 0x2dba5e0.
  At 0x2dbaa7a the key occupies +32 of the result. Other paths store
  3 or 4 there. The cleanup at 0x2dbaacd frees buffers with capacity
  times eight and the loop steps by 32. The tree search at 0x1d660c0
  distinguishes 2 and compares the two payload values by subtraction.
  The layout witness is a two-variant enum carrying Reverse<bool> in
  one variant and Vec<u64> as value. The original type and comparison
  implementation remain unknown. A preliminary Option<bool> build inlined
  tree search and produced 1,496 bytes. A plain bool payload in the first
  enum variant also reproduced the entry, so entry equality alone cannot
  determine the ordering.
* Both routines check 32 before demotion and 63 before promotion on a
  missed compact lookup. The reconstructed entry retains the small deque
  and large BTreeMap cases, including the occupied and vacant results.

## Implementation and comparison

| Target interval | Bytes | Raw equal | PLT32 + GOTPCREL | Equal outside fields | LSDA equal |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x2db4d10..0x2db50ea | 986 | 950 | 8 + 1 | 950/950 | 36 B |
| 0x2dba5e0..0x2dbab3c | 1372 | 1312 | 10 + 5 | 1312/1312 | 56 B |

Two complete, distinct post-ThinLTO STT_FUNC bodies in bodies.bin, both
relocation-qualified, zero whole raw matches, zero unmatched in this pair.
Two clean builds agree on both symbols, body bytes, relocations, LSDA and
frame records. Each four-byte mask comes from an object RELA with addend
-4. The source field must be zero and target rel32 must resolve to the
pinned destination observed in #115. This is a consistency check, not
independent link placement. Short, extended and all 2,358 single-byte
low-bit flips are rejected, including changes inside those masks.

The CIE matches outside the indirect personality displacement. The FDE
comparison checks the extent, augmentation length and CFI program ignoring
trailing zero padding, excluding record length, CIE distance, initial PC
and LSDA pointer. The source LSDA bytes agree at the target FDE's LSDA.
The allocator slot 0x64df4a0 resolves via RELATIVE to 0x635de30 and
0x63f0a50 resolves via JUMP_SLOT to _Unwind_Resume.

## Results and limitations

All ten direct Rust helper destinations are FDE starts. Only 0x234bbe0
and 0x2441910 even agree in size with the corresponding compiled helper
here. See offline.log for all size mismatches, including both search
pairs. No helper credit, separate twin credit, personality, vtable,
whole-image or behavior claim. No gate change. Next investigate whether
the caller of the wide entry constrains its 32-byte value and comparison
specialization enough to reproduce both searches.

### Rebase verification

On 12f061ca5e the occupied insert path changed in the shared module.
Rebuilding twice changed only the module hash in offline.log. The original
entry comparison records and body hashes still reproduce. Catalogue generation
on this base failed on a missing registry hash for the two already registered
assets-a-perp-amounts relocation references. Verified the entire RE-004-i3908-a-perp-amounts
manifest with `sha256sum -c MANIFEST.sha256` in that packet, then restored
only its records.json hash with tools.byte_windows_io.replace_windows using
an empty window delta. No asset window or packet changed.
