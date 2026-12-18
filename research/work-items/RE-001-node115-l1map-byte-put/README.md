# RE-001 #3906 · Does the byte map return its old value?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 3059dbfeea. This addresses the discarded-result miss at 0x3cd8900
in RE-001-node115-alt-l1map-insert. The complete first-party FDE matches
an update that discards the previous byte in the occupied arm.

## Evidence

ELF VA [0x3cd8900, 0x3cd8d2c), 1,068 bytes of .text, FDE and LSDA
addresses in census.json. PT_LOAD mapping and direct calls verified
from four caller FDE starts through 0x2c5367f, 0x3c499aa, 0x55c47ef and
0x55c4aef. Three are the quote-token disable sites described in
RE-006-node115-orderbook-fde-rebuild. Those three set edx to one. The fourth
at 0x3c499aa clears edx. The instruction immediately before each call is
checked. No claim of exhaustive xrefs.

* The tree length comparison at 0x3cd8930 uses 32. The conversion to
  compact rows calls 0x3daa110. The ring search calls 0x4556d70 at
  0x3cd8a86. The comparison at 0x3cd8a95 uses 64. Conversion on a miss
  calls 0x38845e0. The compact insertion at 0x3cd8b4e calls 0x4548df0.
* The tree compares 8-byte keys at 0x3cd8c25. Occupied replacement stores
  one byte at 0x3cd8ba5 or 0x3cd8c64. Tree insertion calls 0x3706800 at
  0x3cd8c9d. Index bounds at 0x3cd8cbd lead to "Out of bounds access",
  Location base/src/l1_map/entry.rs 64:17. census.py checks the message,
  path, length, line, column and linked slot against the object and node.

## Implementation and comparison

discard.rs instantiates the MIT RE-001-node115-foundation-l1map-insert-inlined
entry and storage code with a direct match that returns unit. It imports the
compile-only allocator adapter from RE-001-node115-l1map-sampler. The host
tests use their own allocator. An exploratory wrapper discarding the result
of the Option-returning insert left 1,064 and 1,078 byte bodies. Discarding
the value inside the match instead yields two 1,068 byte instances.

The u8 and bool callers jump to distinct compiled symbols. Each reproduces
the same unlinked code and relocation offsets. Only the u8 instance is
registered. The underlying type remains ambiguous. The two builds and both
instances pass the same checks for each destination, CFI and 36-byte LSDA.
Raw comparison gives 1,020/1,068 bytes equal and 1,016/1,016 outside 13
four-byte PC-relative fields. The exact RELA offsets, types, -4 addends,
symbol names for the u8 instance, linked destinations, hashes and raw
unwind records are in census.json. bodies.bin contains the unlinked section.

## Reproduce

Linux x86-64, rustc +1.95.0 with ThinLTO and 256 codegen units. Source
hashes, versions and exact commands are in offline.log. Only host tests
execute. No node or probe library execution, packages or Cargo graph.

```sh
p=research/work-items/RE-001-node115-l1map-byte-put
python3 "$p/census.py"
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

For initial registration use --write on both scripts, then make catalogue.
Short, long, shifted, swapped from_iter destinations and single-bit changes
at every byte are rejected. Host tests exercise 31/32 demotion, a hit at 64
followed by a miss, extreme keys and byte replacement across representations.

## Limitations

This is one relocation-qualified window. The object and node sizes of
dying_next (850/834), tree collection (393/390) and ring insertion (268/269)
differ. Other helpers still need independent body comparison even where
sizes agree. No vtable, whole-program data placement, linker or component
identity claim. No gate change. Next compare the ring insertion at 0x4548df0 to locate the single-byte size difference.

## Catalogue blocker during the lane replay

On 75ac873a2a, make catalogue failed before the new window could be checked.
The registered assets-a-perp-amounts shard referenced records.json without
its evidence hash in the index. The existing byte_windows_io.replace_windows
helper with an empty window delta restored only the missing manifest pin
`4c6f8e7c104391518f3ba0123237d2e5ed56ecb83934c0bfe6dbefb3bfd269df`
after sha256sum -c MANIFEST.sha256 in RE-004-i3908-a-perp-amounts.
The assets shard and source evidence were unchanged. No assets credit here.
