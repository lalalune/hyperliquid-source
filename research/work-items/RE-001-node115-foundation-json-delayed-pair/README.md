# RE-001 #3906 · Delayed-action JSON tuple and Result cleanup

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 4e024ea5ff. Does the timestamped vector use the plain vector's
error cleanup? Static analysis of two .text FDEs and their immediate edges.

## Observations

ELF virtual addresses, exclusive ends. The dispatcher at 0x3c978f0
calls 0x376c220 and 0x3743b70. The first visitor calls the tuple seed
at 0x376c2be. Its operands at +0x12d and +0x1fe reach the chrono reader
0x3fd2100 and vector reader 0x3fbe210. The latter is also called from
the map visitor at 0x3743cba. Both visitors use collector 0x3cbed70.

| Range | Model | Raw equal | Outside fields | Fields |
|---|---|---:|---:|---:|
| [0x3f2b810,0x3f2b90e) | rust-core Result drop | 224/254 | 222/222 | 8 |
| [0x3f650e0,0x3f654c7) | serde_json next_element_seed | 875/999 | 871/871 | 32 |

At 0x3f65481 and 0x3f654b4 the seed calls the same cleanup. It loads
the word at +16, negates it and branches on no overflow at 0x3f2b825.
Only 0x8000000000000000 takes the error path. The success path reads
the buffer at +24 and length at +32. It passes element+16 to 0x3d8e910
and advances by 328 bytes. The empty loop and zero-capacity tests
are separate. The unwind path calls the same destructor at 0x3f2b8df.
The plain vector Result has the same length and fails at 15 unmasked
offsets starting at +13. Both tuple error paths and the seed share the
I/O cleanup 0x3f38b20.

## Inference and controls

The [existing MIT probe](../RE-001-node115-foundation-json-book-pairs/delayed/vector.rs)
models Time and Vec<DelayedAction>. The local Action is an opaque
drop hook. It recovers the call boundary only. Its body has 45 bytes
against 4,365 at 0x3d8e910. In this build the vector reader (711 bytes),
vector drop (119) and chrono string reader (316) all qualify. Substituting
the external family_b type leaves the 999 seed bytes unchanged but
produces 727, 133 and 268 bytes for the vector reader, vector drop
and tuple Result. The external type qualifies against both visitors,
474/526 and 730/799 raw. The local model misses at 525 and 798 bytes.

Neither build reproduces the visitors' direct pair drop in place.
Their local callees measure 165 and 209 bytes. Two other codegen units
of the local build reproduce [0x36cd9e0,0x36cdaa3), 173/195 raw. Its
two calls to 0x3d8e910 agree with 0x3d54010 and 0x452bd10. Three more
copies call 0x5b1d0f0 instead. These support the stride and destructor
attribution only. No credit for this previously studied family or any
other helper.

The Expected vtable at 0x647cd30 has a single relocated method at +24
to 0x38db600 for "a tuple of size 2". The read.rs location differs at
597 versus 570, column 9. peek_error measures 207 versus 102 bytes.
Paths, nested Action behavior, compiler provenance and recursive
helper and linked image identity remain open. No gate change. Next
test the caller and both cleanup paths with one shared Action model.

## Reproduce

Linux x86-64, repository root, fresh output paths. The prior packet
supplies the locked offline graph. rustc 1.95.0, release optimization,
overflow checks, ThinLTO, 16 units, v0 symbols. Python 3.12 with
assertions, pyelftools, Capstone 5 and GNU c++filt. Neither captured
nor compiled programs run.

```bash
delay=research/work-items/RE-001-node115-foundation-json-delayed-action-rows
vec=research/work-items/RE-001-node115-foundation-json-book-pairs/delayed
q=research/work-items/RE-001-node115-foundation-json-delayed-pair
for i in a b; do
  bash "$delay/build.sh" work/delay74$i
  bash "$vec/build.sh" work/dv74$i work/delay74$i
done
bash "$vec/build.sh" work/dv74c work/delay74a control
python3 -B "$q/rebuild.py" work/dv74{a,b,c} >work/delayed74.log
cmp "$q/offline.log" work/delayed74.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$q" --verify
```

The initial capture used rebuild.py --write, census.py --register and
make catalogue. All 16 local post-ThinLTO objects agree between builds.
[census.json](census.json) records raw hashes, symbols, exception data
and all four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
[offline.log](offline.log) includes helper comparisons and raw call
bytes. Replay checks every destination, rejects individual displacement
mutations, an opcode flip and a one-byte shift. CFI comparison excludes
personality, CIE reference, initial PC and LSDA pointer. The personality
slot and LSDA contents are checked separately.
