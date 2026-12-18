# RE-001 #3906 · Which vote key does the nonce tuple enclose?

Foundation / vendored serde_json. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ea08a19031. One complete .text FDE [0x3f6cff0,0x3f6d4a0)
in ELF virtual addresses. Static analysis only.

## Evidence

0x377c640 calls this seed at 0x377c711 and collector 0x3cba470
at +0x20a. The seed reads a key via 0x40002b0 at +0x130 and a
value via 0x404db80 at +0x190. In the value reader both +0x295
and +0x436 call 0x3ca9720, whose +0x232 calls 0x3735bf0. This
is the second visitor in [the USD rows packet](../RE-001-node115-foundation-json-usd-rows).
Replay follows its +0xd1 call to 0x3f47b60 and verifies the lea at
+0x9d, vtable 0x6488c00, relocated method at +24 to 0x44dc2b0 and
24-byte literal "struct DestinationAndUsd" at 0x7d0c8e. The sibling
value path through 0x3f49340 reaches 0x4035850.

The [MIT probe](vector.rs) uses the [tuple harness](../RE-001-node115-foundation-json-book-pairs/delayed),
family_b UniqueKeyState and the u/n key aliases of
[at_40002b0](../RE-002-node115-elf-json-struct-readers/src/second.rs).
The outer key reader qualifies at 2203/2421 raw. Its two hex reads
reach 0x3fd1e90. Substituting Hash32 as the inner key produces 1211
bytes instead of 1200. Removing the auxiliary I/O consumer produces
1170 and 1163 respectively. The nested key attribution also rests
on the independent formatter path above. Validator and Signature
remain model choices.

## Comparison and limitations

Two clean builds agree on all 16 local post-ThinLTO objects. One
STT_FUNC qualifies, 1074/1200 raw and 1068/1068 outside 33 four-byte
PC32, PLT32 and GOTPCREL fields with addend -4. The short-tuple table
0x647b8f0 resolves to 0x38db600 and "a tuple of size 2" at 0x7a0390.
The ring drop at 0x458cd30 qualifies at 258/294 raw. The caller
misses at 704/705, value reader 3434/3860, tree drop 201/96,
Result drop 193/294 and peek_error 207/102 (compiled/target).
The read.rs location differs at 597 versus 570, column 9.
Helper credit is excluded. Source provenance, recursive helper
closure, data placement and linked identity remain open. No gate
change. Next test which iterator consumers reproduce 0x3930730
and the unwind edge of 0x3f375c0 together.

[census.json](census.json) records raw hashes, fields, destinations
and LSDA bytes. Replay checks each binding, rejects every displacement
mutation despite passing the mask, and rejects a one-byte shift or
opcode mutation. CIE/FDE comparison excludes personality, CIE reference,
initial PC and LSDA address. The personality slot and LSDA contents
are checked separately. [offline.log](offline.log) includes raw call
bytes, helper comparisons and the competing model lengths.

## Reproduce

From repository root with fresh output paths, Linux x86-64, rustc
1.95.0, opt-level 3, overflow checks, ThinLTO, v0 symbols, 16 units.
Python 3.12 with assertions, pyelftools, Capstone 5 and GNU c++filt.
The existing offline lock supplies the dependencies. Neither binary runs.

```bash
delay=research/work-items/RE-001-node115-foundation-json-delayed-action-rows
u=research/work-items/RE-001-node115-foundation-json-destination-vote-pair
for i in a b; do
  bash "$delay/build.sh" work/delay74$i
  bash "$u/build.sh" work/dest74$i work/delay74$i
done
bash "$u/build.sh" work/dest74c work/delay74a control
python3 -B "$u/rebuild.py" work/dest74{a,b,c} >work/ud74.log
cmp "$u/offline.log" work/ud74.log
(cd "$u" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$u" --verify
```

Initial capture uses rebuild.py --write, census.py --register and make catalogue.
