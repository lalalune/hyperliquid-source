# RE-006 #3915 · Book slot positions, pop and swap removal

Component orderbook, static Linux x86-64 node #115. The input is
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 8c8c7668f2. Can published IndexMap operations reproduce the slot
map calls on the book cancellation, peer and collection paths? In particular,
what besides membership does the lookup return?

## Evidence

ELF virtual addresses, exclusive ends. Each range comes from a decoded
.eh_frame FDE checked against the complete compiled symbol. Each listed
call is reachable by following direct control flow from the caller entry.

| Function | Range | FDE | Callers and offsets | Equal before placement |
| --- | --- | --- | --- | --- |
| pop | 0x26f6010..0x26f61d4 | 0xd4689c | 0x23ce3e0 +0xf42, 0x23d0600 +0xf06 | 405/452 |
| swap_remove | 0x4e37a10..0x4e37e5c | 0xf2b6f8 | 0x58e1400 +0x103, 0x58e2a80 +0x14d | 1,028/1,100 |
| get_index_of | 0x4ef4010..0x4ef414f | 0xf34c1c | 0x58e4300 +0x2d5, 0x5b6d8f0 +0x9e | 287/319 |

* The [readback analysis](../RE-006-node115-forward1-map-readback/)
  calls the third function contains. The absence of a value load holds.
  At 0x58e45da the caller tests RAX against 1, then at 0x58e45e9 checks
  RDX against the length. At 0x58e45f7 it triples RDX and at 0x58e45fb
  loads the value at entries + 24 times position + 16. The
  [slot collector](../RE-006-i3915-user-slot-extend/) does the same at
  0x5b6d993, 0x5b6d99e, 0x5b6d9ac and 0x5b6d9b0. This supports an
  optional position in RAX/RDX. On an empty map the tag is zero. With
  one entry a matching key returns position zero.
* Removal instead returns the removed value in RDX on success. It takes
  the key by reference. At 0x4e37a3f the singleton hit clears the entry
  length and uses the saved hash. The general hit moves the last entry
  and updates the moved index at 0x4e37dce when necessary. The missing
  index assertion references the 15 bytes at 0x918ea0.
* The pop helper takes output in RDI and map in RSI. Empty returns tag
  zero at +0x173. Otherwise +0x14 commits the shorter length, +0x24
  reads the saved hash, +0x9b compares the candidate bucket's index,
  and +0x168 copies both payload words to output +8. The two cancellation
  callers check the tag in their stack slots. These edges constrain the
  layout but do not identify every logical use of that specialization.

## Implementation and comparison

[slots.rs](slots.rs) uses the vendored IndexMap 2.10.0, hashbrown 0.15.2
and equivalent 1.0.3 sources from this checkout under their existing terms.
The probe models only single-u64 hashing using the multiply and rotate
observed at 0x4e37af1..0x4e37aff and in the orderbook matching crate.
It makes no claim about the original hasher type. Direct rustc compilation
uses edition 2021, -O, checked overflow, one CGU and inline threshold 650.
Only the position match uses switch-peel-threshold 30. Two independent
builds reproduce both variants. The default switch policy gives 29 placed
misses and different CFI for position. Threshold 30 makes removal 1,106
bytes. Pop agrees under both settings and is counted once. No single
build is claimed to explain all three.

[windows.json](windows.json) records all compiled bodies, input hashes,
relocations, CIE/FDE records, data and alternate results. [offline.log](offline.log)
lists every unplaced difference and binding. Text placement uses 19 PC32
and 19 GOTPCREL RELA fields with S + A - P, A = -4. Destinations come
from #115. Each Location matches the complete 24-byte record and the
RELATIVE path pointer resolves to the compiler's remapped path. The five
panic GOT pointers resolve to registered foundation functions. The
swap_remove assertion helper still has its own relocation differences.
No text masks or copied target instructions. CIE bytes and CFI match,
accounting separately for frame references and four final DW_CFA_nop
bytes in the removal object's last record. No LSDA or vtable dispatch
in these extents. The only unreachable instructions are individual NOPs.

## Reproduce

Run at repository root with work/ available. Linux x86-64, Python 3.12,
Capstone 5.0.7, pyelftools 0.33, rustc +1.95.0 (59807616e). The exact
compiler arguments are in build(). No network, Cargo graph, probe execution
or captured execution. Initial export uses --write redirected to offline.log.
Registration uses --register followed by make catalogue.

```sh
p=research/work-items/RE-006-slot-map-4e37a10
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --rebuild >work/slots-rebuild.log
cmp "$p/offline.log" work/slots-rebuild.log
python3 -B "$p/verify.py" >work/slots-replay.log
tail -n+2 "$p/offline.log" | cmp - work/slots-replay.log
```

## Results and limitations

All three disjoint dependency windows match after placement, 1,871/1,871
bytes (1,720 equal before placement). Zero first-party bytes. Controls
reject every single-byte low-bit change including branch, hash, length,
tag and relocation bytes, shortened extents, changed path, panic pointer
and CFI. Original crate boundaries, private changes, the complete callers,
runtime behavior, data layout beyond referenced items and component
identity remain open. No gate change. Next compare the insertion side
at 0x4eeed90 and check its bucket update and growth calls.
