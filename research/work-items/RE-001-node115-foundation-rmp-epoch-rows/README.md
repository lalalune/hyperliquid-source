# RE-001 #3906 · CValidator rows and the nested EpochDelegation reader

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d4e7351f04. Static only. The foundation-owner-evidence map-reader
list includes two 1,102-byte FDEs. Which one reads delegator state?

## Evidence

ELF virtual addresses, half-open .eh_frame extents. At 0x30e1165 in
0x30e1030 a direct call reaches 0x3766880..0x3766cce. Its key operand
at +0x114 addresses CValidator at 0x7c94ba, followed by a call to
0x2f660a0. The value call at +0x151 reaches 0x3202bc0, which references
total_delegated and delegator_to_epoch_delegation at +0xaec and +0xe3e.
Two calls at +0x288 and +0x8d9 lead to 0x30a2c10. That function calls
the already registered 0x3757280 at +0x135. This nested visitor matches
the compiled User/EpochDelegation instantiation outside its relocations
(1,001 raw bytes of 1,048). It receives no additional window.

The initial allocation is clamped to 16,384 rows of 64 bytes. Zero at
+0x30 bypasses the allocation. The growth helper 0x43bbb80 sets r9d to
64. On the error path the call to 0x3da48c0 at +0x3a5 leads to 0x3904b80.
The visitor releases capacity times 64 bytes at +0x3bf if capacity is
nonzero. The duplicate-key error text is at 0x79dce8.

The other extent, 0x37647b0..0x3764bfe, uses 96-byte rows, cap 10,922.
It reads user and usd via 0x329c120, then vks and hvs via 0x333a320.
The UserUsd/ValueState model differs at seven unmasked bytes from
+0x358 to +0x35f. The compiled loop adds 32 to the row pointer before
calling value cleanup. The target passes the row pointer through and
0x3d89580 loads the field at +32 itself. Equal extent and the same
apparent effective address do not establish equivalence. census.json
retains the negative comparison and offline.log the differing bytes.

The key names in those two nested maps can be checked separately.
0x333a320 calls 0x33194c0 at +0x2ce and +0x3b7 and 0x318d340 at
+0x205 and +0x9b3. Their calls at +0x135 lead to 0x372bc00 and
0x373eb20 respectively. These visitors load lengths 15 and 10 and
pass BridgeValidator at 0x7d22b4 and CValidator at 0x7c94ba.
voters.sh substitutes those key models for the initial Validator and
H160 layout probes. The CValidator inner visitor qualifies (707 raw
of 754), the BridgeValidator one misses by length (677/678), and the
outer mismatch persists at exactly the same seven positions. In the
target, calls at +0x36d and +0x3fc pass rows to 0x3d89580, whereas
+0x3dc calls 0x36d2630, which reads from offset zero of a value.
These are comparison controls only. Neither nested visitor gets credit.

## Implementation and comparison

The user-sets probe with User as outer key produced 1,218 bytes. This
probe specializes the MIT RE-008-alt-exchange-book-rmp L1Map reader with
CValidator and ValidatorState, retains map iterator methods and uses four
codegen units. These choices reproduce the outer visitor. The original
build partition and source names remain inferred.

One new candidate qualifies, zero raw-equal functions. 1,033/1,102 raw
bytes and 1,030/1,030 outside 18 four-byte PC32, PLT32 and GOTPCREL
relocations match. Two clean builds agree on compiled bytes and census.
Each addend is -4. Each displacement resolves to a pinned destination
after GOT lookup as applicable. Single-bit mutations of all fields fail
the binding check. Opcode corruption and one-byte extent shifts also fail.
The compiled exception table matches at the LSDA. The inherited CFI check
excludes the personality pointer, CIE reference, initial location and LSDA
pointer and checks the references separately. Slot 0x64efa28 resolves to
0x5cad7b0. No visitor vtable reference was identified.

## Reproduce

From repository root, Linux x86-64, Python 3.12, pyelftools 0.33, Capstone
5.0.7, GNU c++filt, rustc 1.95.0 with LLVM 22.1.2. Use fresh output
directories. build.sh uses locked vendored dependencies, release ThinLTO,
overflow checks and v0 symbols. No binary execution.

```sh
p=research/work-items/RE-001-node115-foundation-rmp-epoch-rows
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for n in 1 2; do bash "$p/build.sh" "work/epoch13-$n"; done
bash "$p/voters.sh" work/voters14
python3 -B "$p/replay.py" work/epoch13-1 work/epoch13-2 --voters work/voters14/target >work/epoch-check13.log
cmp "$p/offline.log" work/epoch-check13.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used the same source under work/partial13 with adjusted
relative paths and replay.py --write. Registration uses census.py as above
with --register, followed by make catalogue.

## Results and limitations

Only the CValidator outer visitor is proposed for registration. Helper
diagnostics include the 5,835-byte value reader at 0x3202bc0 (5,484 raw
equal), key reader, error constructor, tuple and Vec drops. These qualify
by bytes with their own relocations excluded. Recursive bindings and
unwind remain open. Growth differs at 94/100 bytes, construction at
472/469 and cleanup at 969/308 compiled/target. Allocator, data, vtable,
link placement and whole-ELF identity remain open. No gate change.
Next isolate the drop of the entire tuple versus its second field at
0x37647b0 and check the differing helper at 0x3da48c0.
