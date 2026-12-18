# RE-001 #3906 · Which Rust core operations account for four small foundation FDEs?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 787dc128daed552ead48b4f371269157d293c824. Static only. Foundation
allocation, all four are rust-core dependency instantiations. No first-party
credit, denominator or gate change.

## Evidence

All ranges are half-open ELF virtual addresses in .text. [census.json](census.json)
retains full target hex, object and target hashes, FDE/LSDA addresses, call
sites, recovered tables and the ten operand records.

* **[0x38ed080, 0x38ed0ce)** is called at 0x38ccc0a from the cleanup path
  of 0x38cca40. The loop adds 32 before calling 0x38f0490 and stops at 64.
  On unwind the same callee runs at +32 only if the first element failed.
  The RELATIVE pointer at 0x646edd8 starts a descriptor with size 64,
  alignment 8 and methods 0x46f4af0 and 0x46f46d0. The latter is a
  [two-child constructor](../RE-002-node115-elf-root-constructors/README.md).
  The [Half comparison](../RE-008-alt-exchange-book-multi/README.md)
  for the element destructor and its 136-byte row stride suggest a pair of
  book halves. The probe uses the repository's L1Map and 128-byte levels.
* **[0x38f2d80, 0x38f2d9b)** receives the original second argument of
  [0x3876290](../RE-004-node115-fee-point-classifier/README.md) via r14
  on the exceptional path at 0x3876b65. Both the normal path at 0x3876a6c
  and this destructor skip release on tag 2 or zero capacity. The helper
  compares a dword, loads byte capacity at +8 and pointer at +16, then
  jumps through 0x64df4a0 to 0x635de30. A 64-byte folder containing
  an optional result with two owning alternatives reproduces the code.
  An exploratory explicit three-variant repr(u64) enum gave 35 bytes,
  with separate tests for 0 and 1. The exact payload types remain unknown.
* **[0x38faba0, 0x38fac77)** is reached from action cleanup at 0x38f74f0.
  Outer tag 202 indexes slot 67 at 0x79e718. At 0x38f79ec a byte at
  +8 above 16 selects 0x38f8083, where the capacity at +128 gates a
  release before a tail jump with +16 at 0x38f80b2. This suggests
  [Hip3DeployAction::Star](../../../src/node115-alt-trading-action-serialize/src/deploy.rs),
  its 18th case. In the helper, the high-bit tag plus 7 jumps to
  0x38f35f0 for a two-string map. All six switch entries at 0x79ead8
  agree with compiled offsets 82, 82, 82, 90, 178 and 109. This separates
  three no-drop cases, 16-byte cancels, optional 4-byte assets and
  56-byte orders with optional 32-byte splits. The default releases
  a byte buffer. The optional assets represent the observed sentinel
  test. This does not establish optionality in the wire format.
* **[0x3c4c810, 0x3c4c81b)** is referenced at 0x6487c50 following
  zero, size 8 and alignment 8. Two loads lead to a tail jump to
  [0x43be0a0](../RE-002-node115-ruint-serde-link/README.md). A Debug
  method for a double reference to U256 gives this adapter. The method
  slot and destination matter because the same shape also occurs with
  different callees, including the rejected 0x16873c0 pairing in
  [the copy table](../RE-001-i11355-w14-copy-destination-table/pairs.tsv).
  No source bytes are inherited from that twin.

## Implementation and comparison

[drop.rs](drop.rs), [star.rs](star.rs) and [uint.rs](uint.rs) take typed function pointers
to compiler-generated destructors and formatting methods. The standalone
rustc builds use the existing MIT allocator ABI probe, node115-base,
vendored ruint 1.21.1 and ruint-macro 1.2.1. No Cargo resolution or target
execution. A single-crate Star probe produced 202 bytes with duplicated
  allocator jumps. Compiling the allocator in [driver.rs](driver.rs)
  separately from the library with four codegen units and ThinLTO gave
  215 bytes. The driver stops at object generation with a no-op linker.
  The version is a test input, not a recovered version claim.

| Start | Length | Raw equal | Outside fields | Four-byte fields |
|---|---:|---:|---:|---:|
| 0x38ed080 | 78 | 66 | 62/62 | 4 |
| 0x38f2d80 | 27 | 23 | 23/23 | 1 |
| 0x38faba0 | 215 | 199 | 199/199 | 4 |
| 0x3c4c810 | 11 | 8 | 7/7 | 1 |

Two independent builds reproduce [bodies.bin](bodies.bin) and the records.
Zero raw-identical functions, four relocation-qualified functions, 296/331
raw bytes and 291/291 outside PC32, PLT32 and GOTPCREL fields with addend -4.
The replay checks symbols, destinations, GOT bindings and the unwind PLT
import. It compares FDE contents except CIE distance, initial PC and LSDA
pointer, and all 24 LSDA bytes of the first function. No other body has
an LSDA. It rejects one-bit mutations at every byte including operands,
one-byte shifts, shortening and extension.

## Reproduce

From repository root with the tool versions in [offline.log](offline.log)
and two unused build names, run the following commands.

```sh
p=research/work-items/RE-001-core-adapters-38ed080
bash "$p/build.sh" i17c
bash "$p/build.sh" i17d
python3 -B "$p/census.py" work/i17c work/i17d
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x38cca40 --stop-address=0x38ccc1d artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x38f74f0 --stop-address=0x38f84fc artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3876290 --stop-address=0x3876b72 artifacts/node/115/hl-node
```

Registration uses `python3 -B "$p/register.py"` followed by `make catalogue`.
The repository overlap checker runs before moving just these entries into
dep-rust-core-02.

## Results and limitations

The in-build element destructor is 597 vs 439 bytes, the string map
383 vs 348 and the direct U256
formatter 729 vs 1052. The earlier independent witnesses including
[the map layout](../RE-002-node115-hashbrown-residual-containers-link/README.md)
cover the destination roles. This build does not close them. Further
helper calls, descriptor semantics, original generic types, final
placement, CIE/personality and runtime binding remain open. Next compare
the Level drop inlining with the multi-CGU Half witness.
