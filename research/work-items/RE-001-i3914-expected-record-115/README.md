# RE-001 #3914 · MultiSigVecData expected-type formatter

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 51f52429118. The [L1 inventory](../RE-001-node115-l1-shared-binary-inventory/on-hold.tsv)
leaves 0x3c4d070 on hold. Can one independently compiled MessagePack
reader account for the dispatch to that formatter?

## Observations

The direct call at 0x38d98a1 reaches 0x3c262a0. Its call at 0x3c26300
reaches 0x31fe860. The latter matches a 10,349-byte MultiSigVecData
reader with all 55 data operands, including the jump tables and both
primitive-types locations. Of 81 call operands, 71 reach rebuilt Rust
code. The others reach memcpy, the deallocator or unwind resume.

The reader calls four error visitors counting repeated edges. Its
numeric decoder at 0x347c600 contributes another 14 calls. All 15 distinct
visitors bind the same compiled Expected implementation to slot +24 in
the 32-byte table at 0x64747f8. The node relocation at 0x6474810 resolves
to 0x3c4d070. That 25-byte method references "struct MultiSigVecData"
at 0x7b9e88. All 15 also reference the invalid-type format at 0x44f07a
and the same three helpers at 0x5c4f380, 0x452a050 and 0x3046740.

[The comparison](bodies.tsv) covers 47 distinct complete FDEs including
all immediate Rust callees, these visitors and the formatter. 24,377 of
26,220 raw bytes agree, as do 24,280/24,280 outside four-byte compiler
relocations. The verifier checks range, CIE, frame program, personality
and LSDA including call sites and filters. [The operand walk](links.tsv)
expands the parent, numeric decoder, visitors and formatter, checking 88
data operands and 140 call operands. Node displacements supply destinations.
The remaining terminal bodies have code and unwind comparisons only.

## Reconstruction and controls

[stage.py](stage.py) stages the [state harness](../RE-008-alt-state-type-decoders/)
in ignored space. It uses the vendored types from the
[sequence probe](../RE-001-multisig-vec-bytes-2fb79c0/) and the
[error-drop visitor](../RE-001-i3914-reader-operands-115/keep_io.rs).

* Using primitive_types::U256 for the chain ID corrected the two source
  locations at +8954 and +9615. The default release build still gave
  1,107 bytes for 0x2fb79c0. With 32 units this reader gives 1,149.
* Taking the I/O error destructor's address outside the decoder left
  differences at +26/+27 in 0x30273d0 and +39/+40 in 0x3005060.
  Doing it in visit_map preserved the pointer convention for both.
* With a local H160, the compiler emitted two readers of 2,078 and
  2,083 bytes for one node destination. Using primitive_types::H160
  inside Address unifies +554, +1516, +2022 and +2207 on one compiled
  body matching 0x32e36c0. Rebinding a visitor to the wrong formatter
  or changing an instruction of the formatter fails verification.

This establishes how the type is used. The caller chain supports the
action-wire lead, but it cannot establish the type's own source file
or an independent writer neighbourhood under the
[ownership rules](../RE-001-node115-ownership-rules/rules.md).
Keep R7 open. No registry, denominator or milestone change.

## Offline reproduction

Rust 1.95.0, Linux x86-64, ThinLTO, opt-level 3, overflow checks on,
32 code generation units. The linker wrapper retains the unlinked
objects. No captured program or compiled probe is executed.

~~~sh
p=research/work-items/RE-001-i3914-expected-record-115
d=$(mktemp -d work/expected.XXXXXXXX)
bash "$p/build.sh" "$d" | diff - "$p/offline.log"
python3 -B "$p/verify.py" | diff - "$p/offline.log"
python3 -B -m unittest discover -s tests -p test_l1_shared_expected_record_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
