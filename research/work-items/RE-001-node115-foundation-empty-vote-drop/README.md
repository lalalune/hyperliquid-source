# RE-001 #3906 · Empty vote result cleanup at 0x3010b10

Foundation, rust-core. Linux x86-64 hl-node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Can the two-byte miss in the
[empty vote reader](../RE-001-node115-foundation-empty-vote-rows/)
be explained by the way the compiler passes an I/O error?

## Observations

E8 calls at 0x33050a4, 0x33050d1 and 0x33050e0 in the reader at
0x3304870 reach the same FDE [0x3010b10, 0x3010bdb). For a nonzero
first byte the byte at +8 selects seven signed offsets at 0x6571c4.
Indices 0 and 1 add 16 to RDI before jumping to 0x3025e80. Indices
2 through 4 and higher out-of-range values return. Indices 5 and 6
check the word at +16 and release through 0x64df4a0 (0x635de30)
when nonzero. The zero first-byte path includes a loop at 0x3010bc0
calling 0x3909ff0.

## Compilation and interpretation

Reuse the empty vote model and build the consumer with one codegen
unit, retaining a pointer to the I/O error destructor. The pointer is
never invoked. Both compilations of core::ptr::drop_in_place for the
Result of L1Map<NoVoter, ()> and rmp_serde::decode::Error reproduce
189/203 raw bytes and 187/187 outside four disp32 fields. Removing
only the pointer retention gives 48 8b 7f 10 at +35, a load from
RDI+16. The matching build gives 48 83 c7 10, passing the field
by address. The differences at +36 and +37 are unmasked. This supports
an address-taking ABI in this build. The original flags and concrete
types remain unknown.

The replay checks PC32, PLT32, GOTPCREL and PLT32 at +22, +40,
+142 and +183, all addends -4. Reapplying observed destinations
recovers the target and depends on those bindings. Check all seven
table entries against object section relocations, the CFI tail and
absence of LSDA. Reject a shifted start, truncation, each missing
field and shifted table destinations. A low-bit flip at every byte
breaks full equality and survives masking only inside the four fields.
See census.json, bodies.bin and offline.log for raw bytes, hashes,
bindings, masks and repeated results.

## Reproduce

Repository root on Linux x86-64. Rust 1.95.0, ThinLTO, overflow
checks, v0 symbols. Python 3.12, pyelftools 0.33 and Capstone 5.
Use the existing locked dependencies offline. No binary execution.

~~~sh
base=research/work-items/RE-001-node115-foundation-json-evm-user-rows
p=research/work-items/RE-001-node115-foundation-empty-vote-drop
for i in a b; do
  bash "$base/build.sh" work/deps75$i
  bash "$p/build.sh" work/deps75$i work/retu83$i
done
bash "$p/build.sh" work/deps75a work/retu83c control
python3 -B "$p/rebuild.py" work/retu83{a,b,c} >work/drop83.log
cmp "$p/offline.log" work/drop83.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
~~~

For initial capture append --write to rebuild.py, then use census.py
--register and make catalogue.

## Remaining gaps

The I/O drop at 0x3025e80 differs in size (173/209) and the BTreeMap
iterator helper at 0x3909ff0 differs despite equal size (834).
Both already have independent placements. No additional helper or
caller credit. Next compare iterator allocation paths. CIE, allocator
identity, linked caller ABI and transitive identity remain open.
No gate change.
