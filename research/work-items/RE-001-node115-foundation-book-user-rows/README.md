# RE-001 #3906 · MessagePack book user state at 0x3734590

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 98d620e7ae. Static comparison of one L1Map visitor only.
No execution of the target or the reconstructed reader.

## Evidence

The ELF VA range [0x3734590, 0x3734b2a) is a complete .eh_frame FDE.
The direct call at 0x30d5d95 follows two call sites in 0x31f1170.
Upstream, 0x3072f70 references Books and struct PerpDex with 4 elements.
Downstream, 0x3734724 calls 0x3157750 which reaches the two Oid visitors
0x374a4c0 and 0x374dbf0. Replay checks each edge, following the market
attribution in RE-001-node115-foundation-rmp-trigger-rows. This supports
the perpetual book specialization. That earlier packet's 1508-byte
BookUserState probe failed to match this visitor.

The key path loads User at 0x45a0ec and calls 0x2f660a0. The capacity
comparison at +0x1a uses 0x2492, floor(1 MiB / 112). A zero count skips
allocation at +0x33. The multiplication at +0x35 confirms a 112-byte
stride. Key failure branches at +0x164. A successful value read branches
at +0x1a1 to conversion via 0x3877390. The caller then collects rows at
0x3cb2d50. Its duplicate path branches to 0x3734a97 and loads duplicate
key from 0x79dce8.

At 0x38773b8 the conversion uses input +0x40. Comparing against
0x8000000000000001 selects between moving that map and dropping the
other via 0x38ef150, or taking the iterator path through 0x3bcc2e0.
The stores at 0x387745d..0x387748f transfer the last 24 bytes from
input +0x60 to output +0x40, the first 32 to output +0, and the map
to +0x20. This supports a 120-byte wire value reduced to 88 bytes.
The cleanup offset +0x58 within a row agrees with a 24-byte padded
key region followed by the value and its final set at +0x40.

## Implementation and comparison

The MIT Rust harness uses RE-008-alt-oracle-hip3-template types and
adapts its nested map to transform values by ownership. The model
prefers U when present, otherwise converts the old trigger map u.
It uses a deque of order keys and a set of reduce-only IDs. The
conversion takes those fields before converting the maps so they also
drop on an unwind. The same-slot result handling follows
RE-007-i3916-risk-margin-reader-274f2a0. Field names, aliases, defaults
and exact element types remain inferences. Optional size follows the
trigger packet's layout model. Optional timestamp also fits those
order strides. Companion library consumers retain both market types,
the two order maps and the multisig map. Reducing the library to only
one push and collect pair gave 1535 bytes in a preliminary build.

One post-ThinLTO STT_FUNC matches 1354/1434 raw and 1350/1350 outside
21 actual four-byte PC32, PLT32 or GOTPCREL fields with addend -4.
Zero fully raw matches. bodies.bin contains the unlinked function.
census.json records both hashes, differences, operand bindings,
helpers, FDE, CIE and LSDA. Replay compares CFI except for the
personality, CIE reference, start VA and LSDA address fields and
checks the associated records, personality slot, LSDA bytes and
resume PLT separately. offline.log records both builds and controls.

The compiler uses one tuple destructor symbol for two target functions.
0x3d828b0 handles stored rows, including both loop calls in the vector
drop 0x36d07b0. 0x36ce420 handles the pending tuple on growth unwind.
Both add 0x58, call 0x392f8e0, and reference tree and ring cleanup
0x39337c0 and 0x458bc60. Redirecting the pending tuple call to either
the stored-row or vector function passes masking but fails the binding
checks. Every individual field mutation fails binding checks. Opcode
corruption and a one-byte shift fail comparison. control.sh retains a
standalone value destructor and tests whether a same-size function
with different cleanup still qualifies. It fails with 532 raw bytes equal.

## Reproduce

Run at repository root with fresh output paths, Linux x86-64,
rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and GNU c++filt 2.42. build.sh selects locked
offline release ThinLTO, overflow checks, v0 symbols, 16 codegen units
and five jobs.

```sh
p=research/work-items/RE-001-node115-foundation-book-user-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/book19-1
bash "$p/build.sh" work/book19-2
bash "$p/control.sh"
python3 -B "$p/replay.py" work/book19-1 work/book19-2 \
  --control work/book-drop-control/out >work/checkbook19.log
cmp "$p/offline.log" work/checkbook19.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

## Remaining gaps

The User reader, error constructor, stored-row and vector drops qualify
outside their own fields. No extra credit for helpers or twins. The
value reader (10681 vs 7583), conversion (736 vs 317), growth (94 vs
100) and pending tuple cleanup (204 vs 209) differ in extent. The
539-byte collector differs outside its fields. The shared source drop
symbol cannot establish both target bindings in a single link. Full
data, transitive calls, vtables, unwind graph and identity stay open.
Next isolate the optional-map path in the wire reader. No gate change.
