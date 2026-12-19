# RE-001 #3906 · Reset of a nested L1Map

Foundation, Linux x86-64 hl-node #115, ELF VAs. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 8fd44d014f. Both starts are foundation brackets in the
mapped inventory. What does the first call in each pair of adjacent
[map resets](../RE-001-i3906-smallmap-reset) do?

## Evidence

| Reset FDE | Caller and site | Offset | Tree drop | Slice drop |
| --- | --- | --- | --- | --- |
| 0x2db0900..0x2db0a05 | 0x28cd7a0 at 0x28cec75 | r12+0xe38 | 0x246f2a0 | 0x24b0770 |
| 0x4dc0ac0..0x4dc0bc5 | 0x538cd30 at 0x538e214 | r13+0xe38 | 0x5248f40 | 0x57ddb50 |
| same upper reset | 0x5397b50 at 0x5399034 | r13+0x19a8 | same | same |

Each next call resets a field 248 bytes later. At +0x12 the first
reset negates capacity. Overflow selects the tree at map+8. Otherwise
it computes both live spans with a 64-byte stride. Length zero sets both
counts to zero. The two calls at +0x6b and +0x76 pass each slice, and
capacity zero skips the sized free. If the first slice unwinds the landing
at +0xb7 still drops the other at +0xc0. Both normal and exceptional
exits install the same four words [0,8,0,0] at +0x92 and +0xe7 before
return or resume. The two 40-byte exception tables agree. See offline.log
for caller bytes and census.json for CFI and complete field records.

## Implementation and comparison

probe.rs uses the MIT allocator interface of RE-001-i3906-smallmap-reset
and a minimal specialization of the [vote tracker layout](../RE-008-alt-vote-trackers).
The latter already compares the four cleanup callees with Address and
UniqueKeyState rows. The address, time and quorum representations here
are layout witnesses. The nested map starts at row+24, its tree at +32,
and each value holds two 32-byte maps. The Rust reset assigns a new empty
deque, which explains the writes on both exits. Original field names,
business role and exact type identity remain inferences.

Six units reproduce both reset functions and their slice drops.
Two units reproduce the tree drops through the retained drop_in_place
pointer. The six-unit pointer targets a five-byte forwarder to the same
tree symbol called from reset. That tree body misses at 301 versus 206,
and the two-unit reset misses at 424 versus 261. No single-build closure
claim. Each helper matches its entire target outside object relocations
in the indicated profile. None earns new credit. Deeper helper bindings
are recorded, with body identity beyond these calls still open.

One source body placed at two disjoint FDEs, zero whole raw matches.
231/261 and 233/261 raw. Both match 229/229 outside five PLT32 and
three GOTPCREL fields per reset. Every field has addend -4. Check
the different call vectors, allocator and cleanup slots, resume import,
personality, frame references, CFI and LSDA. Reject both one-byte shifts,
swapped call vectors and a low-bit flip at each byte including the
relocation fields. No vtable reference identified. No gate change.
Next test whether a shared compilation of nested vote drops explains
both cleanup profiles and the transitive iterator helpers.

## Reproduce

Static only. From the repository root, with work/ available, Python 3.12,
Capstone 5.0.7, pyelftools 0.33 and Rust 1.95.0. check.py prints the flags
and rebuilds fresh ThinLTO objects twice per profile. Standard library
only, no Cargo dependencies, linking or execution of compiled code.

```sh
z=research/work-items/RE-001-node115-vote-reset-2db0900
python3 -B "$z/check.py" >work/vote-reset-replay.log
cmp "$z/offline.log" work/vote-reset-replay.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$z" --verify
(cd "$z" && sha256sum -c MANIFEST.sha256)
```

For initial generation add --write to check.py and --register to
census.py and run make catalogue.
