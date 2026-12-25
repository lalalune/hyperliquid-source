# RE-001 #11362 · Which Debug method does the Alloy quantity writer use?

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4f7ca425e189261bb93f0b93aec138555933e3e3. EVM / foundation.
Only this directory. Static ELF virtual addresses.

## Evidence

The action-wire twin record for 0x294a510 left destinations open.
Header and Legacy share the optional writer at 0x2967a00. Its present
arm calls 0x29fe9c0 at 0x2967a21 (see header-optional-quantities).
That second FDE provides a type witness independent of the twin.

* With serializer byte +10 zero, 0x29fea3f loads a qword, allocates
  eight bytes, swaps the qword to big endian and calls 0x25e8220
  with length eight. The normal and cleanup frees share GOT 0x64df4a0.
* Otherwise 0x29fe9e5 takes LowerHex 0x29fcce0. Its digit table is
  0x455d40 and prefix is 0x4790cd. The formatter calls pad_integral
  via 0x64dfa00. The outer write uses a 72-byte, alignment-eight
  Write object with methods at 0x2b41530, 0x2b412d0 and 0x2a91720.
  Successful formatting feeds 0x25e8750.
* A nonzero AL from core::fmt::write branches at 0x29fea11 to
  0x29feac8. The unwrap failure call at 0x29feae7 resolves via
  0x64df6a0 to 0x1680c30. R8 points at a location identifying
  ruint/src/support/serde.rs line 48 column 10 (path prefix redacted).
  RCX points at 0x6443eb8, a zero-sized, alignment-one Debug table.
  Its only relocation at +24 resolves to 0x294a510.

## Implementation and comparison

The independent probe in replay.py requests the licensed Rust sysroot
implementation through a trait object. Object-only fat LTO emits a
21-byte method with an extra GOT operand, an extent mismatch. Requesting
link output too produces matching extracts twice. The probe's main PC32
selects the table, its ABS64 at +24 selects the method, and the method
PC32 selects the five bytes Error. This distinguishes the method from
another LTO copy. The target uses RELATIVE at +24, checked at base zero.
The twin's identical literal at 0x7d9d2f fails the target displacement.

| ELF VA | Input | Raw equal | After placement |
|---|---|---|---|
| 0x294a510 | rustc 1.95.0 core::fmt::Error Debug | 21/25 | 25/25 |
| 0x6443eb8 | Debug table before dynamic relocation | 32/32 | method verified |
| 0x601623 | Error literal | 5/5 | 5/5 |
| 0x29fe9c0 | RE-002-node115-deps-wave-alloy-serde all8 | 268/328 | 328/328 |

Two complete FDEs, neither raw-exact. No masks. S-4-P uses the addressed
literal, code, GOT slot or PLT entry as applicable. The archived ruint
object contributes six PC32, six GOTPCREL and three PLT32 fields. The
plan checks target bindings, without recovering original linker symbols.
Eleven dynamic RELATIVE entries and the _Unwind_Resume JUMP_SLOT checked.
All 390 single-byte low-bit flips and 15 shifted writer destinations fail.

Controller candidate for 0x294a510..0x294a529 is rust-core
<core::fmt::Error as Debug>::fmt with its own literal and table above.
Keep shared dependency accounting. No additive coverage, unique crate
version, full panic reachability, LSDA, final dynamic Write receiver,
whole-program linkage or gate claimed. Next trace 0x2337060's direct
quantity call and distinguish the signed authorization wrapper.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, pyelftools 0.33
and rustc 1.95.0 for x86_64-unknown-linux-gnu. No Cargo dependencies.
Compiler inputs, commands, section bytes, SHA-256 values, .eh_frame
bounds, instructions and controls are in offline.log. Temporary probe
builds under work/ are never executed. No captured code runs.

    d=research/work-items/RE-001-node115-function-owners/quantity-error-vtable
    python3 -B "$d/replay.py" >work/vt11362 && cmp work/vt11362 "$d/offline.log"
