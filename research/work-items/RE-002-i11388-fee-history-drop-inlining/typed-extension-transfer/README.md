# RE-002 #11388 · Typed extension transfer into fee-history storage future

EVM RPC, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1730c32529424092db58b37eaeb4f1c814834dba. MIT probe and projection.

## Reproduce

From repository root with work/ present, Python 3.12.3, Capstone
5.0.7, pyelftools 0.33, ar 2.42 and x86_64 Linux rustc 1.95.0.
The replay reruns empty-range-state and its sibling prerequisites.

```sh
d=research/work-items/RE-002-i11388-fee-history-drop-inlining/typed-extension-transfer
python3 "$d/replay.py" >work/itype
cmp work/itype "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The sibling stopped before the call at ELF VA 0x2a201c9. The RE-011
whole-future harness explicitly excluded this lookup. [Offline log](offline.log)
contains all 471 bytes decoded at 0x2a06530, the caller slices, relocation,
control data and direct helper FDE checks. The caller invokes 0x2a0acc0
itself after a successful lookup. This is a sibling call in the poll,
not a call instruction inside the lookup.

* 0x2a0654c calls 0x232ae70 with a destination at rsp+0x90 before
  either null or empty checks. R14 holds the incoming RDX table pointer.
* 0x2a0658e masks the high key word with table +8. Sixteen control
  bytes are compared with 0x53 from 0x4557f0. Low set bits select
  candidates. Both words at control_base - 32*(index+1) must match
  0xa65ad9692065030d37ae65ed6e200eef (little endian). After exhausting
  candidates a 0xff lane ends search. Otherwise advances are 16,32,48,...
  with masking on reentry. The table resembles a typed extension map.
* 0x2a06603 calls slot +40 on the entry pair. 0x2a0660f calls slot
  +24 on the returned pair **before** testing its data pointer and
  comparing both returned identity words. Concrete types and slot
  implementations remain unknown.
* Misses, null data or wrong identity store the high-bit sentinel and
  byte 37 at output +16, then call 0x29e4c10 on the initial temporary.
  The poll loads that byte at 0x2a201e9. For a match the GLOB_DAT
  memcpy slot 0x64df508 receives 144 bytes. The poll stores the first
  120 at future +0x160, then 17 at +0x2c9. Seven trailing bytes of
  padding are unconstrained. It stores bounds at +0x2a8/+0x2b0,
  pointer to +0x160 at +0x2c0 and zero at +0x2c8. At 0x2a20457
  RSI points to +0x1d8 and RDX receives R15.

## Implementation and comparison

lookup.rs searches logical keys independently of physical probing.
Two rustc --edition=2021 -O -C overflow-checks=yes builds agree by
digest. Only probes run. replay.py interprets live instruction effects
with synthetic memory and normal returning hooks for construction,
both indirect calls, memcpy and destruction. The first temporary has
a nonsentinel first word. Bytes increase from seed for the temporary
and decrease for the extension, modulo 256. Input tuples give probe
group (-2 null, -1 empty), lane, key presence, returned data presence,
returned identity and seed. Drop rows report caller tag and whether
both indirect calls ran. Transfer rows give both destination byte strings.

## Results and limitations

124/124 Rust results agree with the projection, 24 transfers and 100
drops. Six mutations give 100,72,24,24,96,96 differences. Cases include
wrong halves, control collisions, tombstones and wrapping across bucket
63. A preliminary full synthetic table exhausted the instruction budget
on miss. Final groups reserve an empty lane even for last-lane hits so
mutated keys also terminate. These are probe fixtures, not claims about
reachable table load factors or null object validity.

90/107 decoded lookup instructions visited across cases, all instructions
from 0x2a0653e up to 0x2a066da. Stack setup, epilogue and unwind excluded.
No masks, compiled identity registration or full gate requested. No claim
about actual helper effects, storage execution or later error conversion.
Next resolve the temporary's ownership fields in 0x232ae70 and 0x29e4c10.
