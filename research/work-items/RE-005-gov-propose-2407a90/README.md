# RE-005 #3912 — How does GovPropose write its category and nonce?

Component `action-wire`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `db1ec75a12`. This static comparison covers both
MessagePack arms and two field writers per serializer. Six complete functions
qualify after relocation. Three add new coverage. No component or project gate is requested.

## Observations

All addresses are ELF VAs. Extents are half-open .text ranges from the target
FDEs. Each object function has the same size as its target. For each row the
linked probe and target agree on CIE and CFI as checked by the tagged-order
packet's Image reader, with no LSDA. The last two columns count equal bytes
before relocation and outside relocation operands, respectively.

| Inferred role | Start | End | FDE | rel32 fields | Raw | Fixed |
|---|---|---|---|---:|---:|---:|
| Borrowed GovPropose | 0x2407a90 | 0x2407d3a | 0xd09364 | 24 | 600/682 | 586/586 |
| Borrowed category | 0x245b570 | 0x245b667 | 0xd112c0 | 10 | 211/247 | 207/207 |
| Borrowed final u64 | 0x2458a00 | 0x2458a85 | 0xd10e14 | 2 | 127/133 | 125/125 |
| Owned category | 0x245a590 | 0x245a938 | 0xd11214 | 12 | 888/936 | 888/888 |
| Owned final u64 | 0x2459630 | 0x24596b5 | 0xd11080 | 2 | 127/133 | 125/125 |
| Owned GovPropose | 0x2407d40 | 0x240811d | 0xd093b0 | 20 | 918/989 | 909/909 |
| All six | | | | 70 | 2871/3120 | 2840/2840 |

Only 0x2407a90, 0x2407d40 and 0x245a590 are new (2406/2607 raw, 2383/2383 fixed, 56 operands).
The borrowed category is already registered by RE-010-i3912-direct-action-serializers
and both nonce writers by RE-002-node115-rmp-serializer-link. Here the parent
edges identify those three prior functions in the shared derive build.

The blocks ending with calls at 0x2bcf4ce (dispatcher 0x2bce570) and 0x2bccb4e
(0x2bcbbf0) advance the input by eight and load Action, GovPropose, type and
govPropose with lengths. Their callees are 0x2407a90 and 0x2407d40. The former
reads a value at payload +48 for 0x285f320, a chain byte at +88, pointer/length
pairs +8/+16 and +32/+40 for title and description, a category byte +89 and a
qword +80. These fit two strings, a U256, a u64 and two enums. These Rust
types and the owned/borrowed labels are inferences.

At 0x2407cec and 0x2407d10 the borrowed arm calls its two field functions in
order. The owned arm calls its pair at 0x2407f92 and 0x2407fb3. Both pass the
nonce key at 0x5ed1a3. The 133-byte writers have distinct string and integer
call destinations and differ outside those operands only at +29 (writer flag
displacement 11 versus 27). Each is selected through its own caller relocation.

Signed table entries relative to 0x5ec7f0 select offsets 289, 439, 421, 430
within the borrowed arm for Local, Sandbox, Testnet, Mainnet. The category
tables at 0x5ed154 and 0x5ed144 select offsets 67, 189, 128, 147 and 112, 321,
187, 252 within the respective borrowed and owned writers. In that order the
strings are accelerated, constitutional, ecosystem and electoral. The borrowed
path references pooled bytes. The owned writer emits immediate stores,
including overlapping stores for the longer strings, and has ten calls to
0x231e050. Both references to its table are checked.

## Reproduce

From the repository root on Linux x86-64 with cached locked dependencies,
rustc 1.95.0 (59807616e), GNU binutils 2.42, Python 3.12.3 and pyelftools,
use fresh output directories. No captured executable or probe is run.

```sh
p=research/work-items/RE-005-gov-propose-2407a90
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/gp91c
bash "$p/build.sh" work/gp91d
python3 -B "$p/census.py" --builds work/gp91c work/gp91d | diff -u "$p/offline.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
objdump -d -Mintel --start-address=0x2407a90 --stop-address=0x2407d3a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2407d40 --stop-address=0x240811d artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x245a590 --stop-address=0x245a938 artifacts/node/115/hl-node
python3 -B "$p/register.py"
make catalogue
python3 -B -m unittest tests.test_register_census_delta
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

The build uses the RE-010-alt-action-deserializers harness lock
`f9a1bc644d84934a88f5525dfab519d6ab5a1072745a780bbb8b9804c8f06655`.
The MIT probe adapts U256 and hex serialization from
`src/node115-alt-trading-action-serialize`. It uses serde derive and
rmp-serde, ThinLTO, 16 codegen units, opt-level 3 and overflow checks.
As in the UserSetAbstraction probe, only scratch copies receive inline
annotations and the tagged serializer function pointer escape. The second
tagged payload with a different final key exercises sharing of the u64
writer. It is a compiler control, with no claim of a second target action.

## Comparison and limits

Two clean builds reproduced the same object slices, relocations, linked
bindings and controls. The concatenated object bytes are in `bodies.bin`.
`census.json` includes offsets, hashes, unmodified caller blocks, table
destinations, control bodies and per-function results. Only four-byte
R_X86_64_PC32 and R_X86_64_PLT32 operands with addend -4 are masked. Resolving
those fields to the independently checked target destinations recovers every
byte. Individual bit flips at each byte fail fixed-byte comparison or change
a required destination. One-byte truncation and extension both fail.
The 713-byte map and array length functions at 0x25e7670 and 0x25e7940 also
qualify in this build and receive no new credit.

The earlier 724-byte candidate in RE-005-i3912-action-wire-rebuild-category-native
remains a negative result. Here the tagged enclosing action and both writer
contexts produce the complete 936-byte writer. Renaming the auxiliary time
field to nonce shortens the borrowed arm to 670 bytes. The derived owned
parent measures 780/989 bytes by length, or 882/989 without the U256 and hex
inline constraints. Neither failed candidate is registered.

The explicit build instead uses the same six fields and an explicit tagged
struct writer with seven entries. It separates the last field and compound
end in a non-inlined function, propagates its error, and uses LLVM
`-cold-callsite-rel-freq=1`. This inlines the short title key and retains the
description key call and both reserve paths. The complete owned parent
qualifies, including its call to a second matching copy of the owned category
writer. The explicit nonce callee is only 123/133 bytes by length. The shared
derive build supplies the independent 133-byte field match. These are separate
compilations, with no linked closure claim across them.

The remaining helper lengths are in `offline.log`. Both write_str and
write_uint pairs, serialize_uint and U256 still differ in size. Matching lengths alone give
no credit for allocation or marker helpers. No transitive helper, dispatcher,
global data placement, vtable, whole unwinding section, original build graph,
runtime behavior or whole-ELF equivalence is inferred. Next test whether the
explicit writer can retain the common 133-byte u64 implementation.
