# RE-001 #3906 · Foundation JSON vote map at 0x27cc670

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 3dc4885888. Can the existing MIT row_reads model for
0x3739a70 explain a second, independently located JSON map reader?

## Observations

The complete FDE covers [0x27cc670, 0x27cca3d). The reader at 0x1f38bd0
references UniqueKeyState and vts and calls 0x2d97000 at 0x1f38f13 and
0x1f391fd. Its call at 0x2d97235 selects this visitor. The multiplier
at 0x27cc6c0 and the growth stride at 0x43bd11c both give 304 bytes.
The visitor compares against 0x86 and 0x87, checks capacity at 0x27cc83e
and branches on duplicate at 0x27cc895. The data at 0x5f7454 says
`duplicate key`.

The key call at 0x27cc712 enters 0x2943460. It checks 114 at 0x294355d.
Via 0x1df0720 the reader reaches 0x287e450. The reference at 0x287e86b
selects 0x643f1a8. For each compiled object table slot the R_X86_64_64
referent agrees with the target RELATIVE referent over the full declared
length. All 114 labels are distinct and in order from a to ttt. Equal
lengths in the first two slots conceal different referents in the raw table.

The value call at 0x27cc759 leads through 0x1dbbd70 to 0x1eaa1c0, which
references ValueState, vks and hvs. The two nested paths through 0x2d881c0
and 0x2d7c2b0 lead to 0x27b2760 and 0x2799140. Both call 0x1e3e7c0.
The growth calls use 20 and 32 byte strides. Drop code at 0x2301c00
scales by 32 and 20. offline.log records the individual sites.

## Interpretation and limits

The existing RE-001-node115-foundation-json-global-vote-rows harness
models VoteGlobalAction keys and ValueState values with Hash32 and
CValidator keys and unit payloads. Its build adds ordering derives to
the RE-008 vote declarations in the temporary build directory. Nested
types, storage ordering and the original compiler context remain inferred.

Two clean builds give one relocation-qualified FDE, 876/973 bytes equal
raw and 873/873 equal outside 25 four-byte PC32, PLT32 or GOTPCREL
fields with addend -4. Each destination is checked separately, including
memcpy and _Unwind_Resume. The 108-byte exception table agrees. Replay
checks CIE/FDE data with personality slot, CIE reference, PC and LSDA
references handled separately. Both one-byte shifts and six code edits
fail comparison. Changing each displacement by one bit or substituting
any of three other drops passes masking and fails binding. The same
compiled code qualifies at 0x3739a70. Exchanging the two target bodies
fails binding. Only the lower extent is registered here.

Five local helper comparisons qualify without additional credit. The key
reader measures 6714/6707 compiled/target bytes, growth 88/100,
collector 570/9346, key drops 790/793 and 743/779 and value drop 144/362.
Next compare nested key dispatch and cleanup paths. No claim of raw body
identity, recursive helper, data, vtable, allocator or whole-ELF closure.
No acceptance gate change.

## Reproduction

Run at repository root on Linux x86-64 with rustc 1.95.0, Python 3 with
assertions, pyelftools, Capstone and GNU c++filt. Use two fresh directories.
The shared build pins locked offline release, ThinLTO, v0 symbols, four
codegen units and five jobs. Neither executable is run.

```sh
p=research/work-items/RE-001-node115-global-vote-map-27cc670
base=research/work-items/RE-001-node115-foundation-json-global-vote-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
(cd "$base" && sha256sum -c MANIFEST.sha256)
for i in 1 2; do bash "$base/build.sh" "work/global25-$i"; done
python3 -B "$p/votes.py" work/global25-1 work/global25-2 >work/global25.log
cmp "$p/offline.log" work/global25.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used votes.py with --write. Registration uses census.py
with --register followed by make catalogue.
